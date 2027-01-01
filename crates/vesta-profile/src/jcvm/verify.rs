//! Verify entry-point stack and local types along reachable control flow.
use super::{
    file_view, registry, FieldType, InterfaceTable, Invocation, MethodSignature, MethodType,
    Native, Op, Program,
};
use super::{words, IntegerOp, WordSize};
use crate::{Error, Result};
use alloc::{collections::BTreeMap, vec, vec::Vec};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Unused,
    Interface(u16),
    Intersection {
        base: Option<u16>,
        interfaces: InterfaceSet,
    },
    Resources,
    ReturnAddress(usize),
    Exception(MethodType),
    New(usize),
    NewPin(usize),
    NewObject(usize),
    NewHelper(usize, u16),
    Helper(u16),
    UninitializedHelper(u16),
    Pin,
    OwnerPin,
    ExtendedPin,
    PredecrementPin,
    UninitializedThis,
    Null,
    Reference,
    /// Reference read from a local field whose Descriptor is absent.
    ErasedReference,
    Short,
    Int,
    This,
    Aid,
    Applet,
    ExtendedLength {
        implemented_by_this: bool,
    },
    MultiSelectable {
        implemented_by_this: bool,
    },
    Apdu,
    Digest,
    Checksum,
    RandomData,
    OneShot(super::OneShotKind),
    Buffer,
    BooleanArray,
    ShortArray,
    IntArray,
    ObjectArray,
    TypedArray(u16),
    // A join can infer a class or a set of interface bounds not named by any
    // array descriptor in the input CAP.
    ArrayBound(MethodType),
    ArrayIntersection {
        base: Option<u16>,
        interfaces: InterfaceSet,
    },
}

// A control-flow join can retain several unrelated interface bounds. Compact
// CAP lists at most fifteen interfaces per class and fourteen ancestors per
// interface. Index the immutable CAP table so frame slots remain Copy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InterfaceSource {
    Class(Option<u16>),
    Interface(u16),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct InterfaceSet {
    source: InterfaceSource,
    mask: u16,
}

impl InterfaceSet {
    fn entries(self, table: &InterfaceTable) -> impl Iterator<Item = (u16, u16)> + '_ {
        let (class, interface) = match self.source {
            InterfaceSource::Class(owner) => (Some(owner), None),
            InterfaceSource::Interface(id) => (None, Some(id)),
        };
        let implemented = class.into_iter().flat_map(|owner| {
            table
                .implementations
                .range((owner, 0)..=(owner, u16::MAX))
                .map(|((_, id), _)| *id)
        });
        let ancestors = interface.into_iter().flat_map(|id| {
            core::iter::once(id).chain(table.interface_ancestors(id).iter().copied())
        });
        implemented
            .chain(ancestors)
            .enumerate()
            .filter_map(move |(index, id)| {
                let bit = 1u16 << index;
                (self.mask & bit != 0).then_some((bit, id))
            })
    }
}

impl From<FieldType> for Kind {
    fn from(ty: FieldType) -> Self {
        match ty {
            FieldType::Interface(id) => Kind::Interface(id),
            FieldType::Int => Kind::Int,
            FieldType::IntLow => Kind::Short,
            FieldType::Helper(c) => Kind::Helper(c),
            FieldType::This => Kind::This,
            FieldType::Applet => Kind::Applet,
            FieldType::Object
            | FieldType::SharedApplet
            | FieldType::GpRegistryEntry
            | FieldType::GpSecureChannel => Kind::Reference,
            FieldType::Resources => Kind::Resources,
            FieldType::Pin => Kind::Pin,
            FieldType::OwnerPin => Kind::OwnerPin,
            FieldType::ExtendedPin => Kind::ExtendedPin,
            FieldType::PredecrementPin => Kind::PredecrementPin,
            FieldType::Aid => Kind::Aid,
            FieldType::OneShot(kind) => Kind::OneShot(kind),
            FieldType::RandomData => Kind::RandomData,
            FieldType::Checksum => Kind::Checksum,
            FieldType::Digest => Kind::Digest,
            FieldType::TypedArray(id) => Kind::TypedArray(id),
            FieldType::ObjectArray => Kind::ObjectArray,
            FieldType::IntArray => Kind::IntArray,
            FieldType::ShortArray => Kind::ShortArray,
            FieldType::BooleanArray => Kind::BooleanArray,
            FieldType::ByteArray => Kind::Buffer,
            FieldType::Boolean | FieldType::Byte | FieldType::Short => Kind::Short,
        }
    }
}

impl From<MethodType> for Kind {
    fn from(ty: MethodType) -> Self {
        match ty {
            MethodType::Unused => Self::Unused,
            MethodType::Resources => Self::Resources,
            MethodType::Pin => Self::Pin,
            MethodType::OwnerPin => Self::OwnerPin,
            MethodType::ExtendedPin => Self::ExtendedPin,
            MethodType::PredecrementPin => Self::PredecrementPin,
            MethodType::OneShot(kind) => Self::OneShot(kind),
            MethodType::RandomData => Self::RandomData,
            MethodType::Checksum => Self::Checksum,
            MethodType::Digest => Self::Digest,
            MethodType::Aid => Self::Aid,
            MethodType::Object => Self::Reference,
            MethodType::CardRuntimeException
            | MethodType::CardException
            | MethodType::RemoteException
            | MethodType::IoException
            | MethodType::UserException
            | MethodType::ServiceException
            | MethodType::StringException
            | MethodType::SuciException
            | MethodType::GeoException
            | MethodType::SimViewException
            | MethodType::UiccException
            | MethodType::UiccSystemException
            | MethodType::SuspendException
            | MethodType::AdminException
            | MethodType::ToolkitException
            | MethodType::DateTimeException
            | MethodType::TlvException
            | MethodType::UtilException
            | MethodType::CryptoException
            | MethodType::PinException
            | MethodType::SystemException
            | MethodType::ApduException
            | MethodType::TransactionException
            | MethodType::IsoException
            | MethodType::ArithmeticException
            | MethodType::ClassCastException
            | MethodType::IndexOutOfBoundsException
            | MethodType::ArrayIndexOutOfBoundsException
            | MethodType::ArrayStoreException
            | MethodType::NegativeArraySizeException
            | MethodType::SecurityException
            | MethodType::NullPointerException
            | MethodType::Throwable
            | MethodType::Exception
            | MethodType::RuntimeException => Self::Exception(ty),
            MethodType::Short => Self::Short,
            MethodType::Int => Self::Int,
            MethodType::BooleanArray => Self::BooleanArray,
            MethodType::IntArray => Self::IntArray,
            MethodType::ShortArray => Self::ShortArray,
            MethodType::TypedArray(id) => Self::TypedArray(id),
            MethodType::ObjectArray => Self::ObjectArray,
            MethodType::Buffer => Self::Buffer,
            MethodType::Apdu => Self::Apdu,
            MethodType::Applet => Self::Applet,
            MethodType::ExtendedLength {
                implemented_by_this,
            } => Self::ExtendedLength {
                implemented_by_this,
            },
            MethodType::MultiSelectable {
                implemented_by_this,
            } => Self::MultiSelectable {
                implemented_by_this,
            },
            MethodType::Interface(id) => Self::Interface(id),
            MethodType::Helper(class) => Self::Helper(class),
            MethodType::This => Self::This,
        }
    }
}

impl InterfaceTable {
    pub(crate) fn reference_assignable(&self, actual: MethodType, expected: MethodType) -> bool {
        Kind::from(actual).assignable_to(Kind::from(expected), self)
    }

    pub(crate) fn component_assignable(&self, actual: u16, expected: u16) -> bool {
        // The ordinary reference verifier models the current applet and its
        // ancestors as This. Array allocation retains the declared class.
        if let Some(base) = self.applet_family.iter().position(|id| *id == expected) {
            return self.applet_family[base..].contains(&actual);
        }
        self.array_components
            .get(&actual)
            .zip(self.array_components.get(&expected))
            .is_some_and(|(&a, &b)| self.reference_assignable(a, b))
    }
}

impl WordSize for Kind {
    fn words(self) -> usize {
        if self == Kind::Int {
            2
        } else {
            1
        }
    }
}

impl Kind {
    fn uninitialized(self) -> bool {
        matches!(
            self,
            Self::New(_)
                | Self::NewPin(_)
                | Self::NewObject(_)
                | Self::NewHelper(_, _)
                | Self::UninitializedHelper(_)
                | Self::UninitializedThis
        )
    }

    fn helper_bound(self) -> Option<u16> {
        match self {
            Self::Helper(class) => Some(class),
            Self::Intersection { base, .. } => base,
            _ => None,
        }
    }

    fn interfaces(self) -> Option<InterfaceSet> {
        let source = match self {
            Self::Intersection { interfaces, .. } => return Some(interfaces),
            Self::This => InterfaceSource::Class(None),
            Self::Helper(class) => InterfaceSource::Class(Some(class)),
            Self::Interface(id) => InterfaceSource::Interface(id),
            _ => return None,
        };
        Some(InterfaceSet {
            source,
            mask: u16::MAX,
        })
    }

    fn component(self, table: &InterfaceTable) -> Option<Self> {
        match self {
            Self::ObjectArray => Some(Self::Reference),
            Self::TypedArray(id) => Some(Self::from(*table.array_components.get(&id)?)),
            Self::ArrayBound(ty) => Some(Self::from(ty)),
            Self::ArrayIntersection { base, interfaces } => {
                Some(Self::Intersection { base, interfaces })
            }
            _ => None,
        }
    }

    fn array_of_bound(self) -> Self {
        match self {
            Self::Interface(id) => Self::ArrayBound(MethodType::Interface(id)),
            Self::Helper(id) => Self::ArrayBound(MethodType::Helper(id)),
            Self::Exception(ty) => Self::ArrayBound(ty),
            Self::Pin => Self::ArrayBound(MethodType::Pin),
            Self::Intersection { base, interfaces } => Self::ArrayIntersection { base, interfaces },
            _ => Self::ObjectArray,
        }
    }

    fn implements(self, id: u16, table: &InterfaceTable) -> bool {
        match self {
            Self::Intersection { interfaces, .. } => {
                interfaces.entries(table).any(|(_, bound)| bound == id)
            }
            Self::This => table.implementations.contains_key(&(None, id)),
            Self::Helper(class) => table.implementations.contains_key(&(Some(class), id)),
            Self::Interface(child) => child == id || table.interface_ancestors(child).contains(&id),
            _ => false,
        }
    }

    fn assignable_to(self, expected: Self, table: &InterfaceTable) -> bool {
        if self == Self::Unused || expected == Self::Unused {
            return false;
        }
        if matches!(self, Self::Int | Self::ReturnAddress(_))
            || matches!(expected, Self::Int | Self::ReturnAddress(_))
        {
            return self == expected;
        }
        if let (Self::TypedArray(a), Self::TypedArray(b)) = (self, expected) {
            return table.component_assignable(a, b);
        }
        if let (Some(actual), Some(bound)) = (self.component(table), expected.component(table)) {
            return actual.assignable_to(bound, table);
        }
        if let Some(package) = table.security_package {
            if let Some(actual) = self.helper_bound() {
                let base = match expected {
                    Self::Digest => Some(11),
                    Self::RandomData => Some(14),
                    Self::Checksum => Some(21),
                    _ => None,
                };
                if base.is_some_and(|t| table.is_subclass(actual, u16::from_be_bytes([package, t])))
                {
                    return true;
                }
            }
            let initialized = Self::Helper(u16::from_be_bytes([package, 26]));
            if (self == Self::OneShot(super::OneShotKind::InitializedDigest)
                && expected == initialized)
                || (self == initialized && expected == Self::Digest)
            {
                return true;
            }
        }
        self == expected
            || matches!(expected, Self::Interface(id) if self.implements(id, table))
            || matches!(expected, Self::Intersection { base, interfaces }
                if base.is_none_or(|base| self.assignable_to(Self::Helper(base), table))
                && interfaces.entries(table).all(|(_, id)| self.implements(id, table)))
            || matches!((self.helper_bound(), expected), (Some(actual), Self::Helper(base)) if table.is_subclass(actual,base))
            || matches!(
                (self, expected),
                (Self::OneShot(super::OneShotKind::Random), Self::RandomData)
                    | (
                        Self::OneShot(
                            super::OneShotKind::Digest | super::OneShotKind::InitializedDigest
                        ),
                        Self::Digest
                    )
            )
            || (matches!(
                self,
                Self::OwnerPin | Self::ExtendedPin | Self::PredecrementPin
            ) && expected == Self::Pin)
            || matches!((self.helper_bound(), expected), (Some(c), Self::OwnerPin | Self::Pin) if table.owner_pin_slots.contains_key(&c))
            || (self == Self::PredecrementPin && expected == Self::ExtendedPin)
            || matches!(expected, Self::Exception(ty) if self.exception_type(table).is_some_and(|actual| actual.exception_ancestors().any(|ancestor| ancestor == ty)))
            || matches!((self, expected), (Self::Exception(ty), Self::Helper(class))
                if table.platform_exception_class(class).is_some_and(|e| ty.exception_ancestors().any(|ancestor| e.method_type() == ancestor)))
            || (self == Self::This
                && matches!(
                    expected,
                    Self::Applet
                        | Self::MultiSelectable {
                            implemented_by_this: true
                        }
                        | Self::ExtendedLength {
                            implemented_by_this: true
                        }
                ))
            || (self == Self::Null && expected != Self::Short && !expected.uninitialized())
            || (expected == Self::Reference && self != Self::Short && !self.uninitialized())
    }

    fn exception_type(self, table: &InterfaceTable) -> Option<MethodType> {
        match self {
            Self::Exception(ty) => Some(ty),
            _ => Some(table.exception_class(self.helper_bound()?)?.method_type()),
        }
    }

    fn merge(self, other: Self, table: &InterfaceTable) -> Option<Self> {
        match (self, other) {
            (a, b) if a == b => Some(a),
            (a, b) if a.uninitialized() || b.uninitialized() => None,
            (Self::Short | Self::Int | Self::ReturnAddress(_), _)
            | (_, Self::Short | Self::Int | Self::ReturnAddress(_)) => None,
            (Self::Null, kind) | (kind, Self::Null) => Some(kind),
            (Self::ErasedReference, _) | (_, Self::ErasedReference) => Some(Self::ErasedReference),
            // Keep the stored representation when both bounds are equivalent.
            (a, b) if b.assignable_to(a, table) => Some(a),
            (a, b) if a.assignable_to(b, table) => Some(b),
            (a, b) if a.component(table).is_some() && b.component(table).is_some() => Some(
                a.component(table)?
                    .merge(b.component(table)?, table)?
                    .array_of_bound(),
            ),
            // OwnerPIN implements PIN independently of the OwnerPINx interfaces.
            (Self::OwnerPin, Self::ExtendedPin | Self::PredecrementPin)
            | (Self::ExtendedPin | Self::PredecrementPin, Self::OwnerPin) => Some(Self::Pin),
            (a, b) => {
                // Allocated exceptions and VM-provided exceptions have the
                // same class hierarchy at a control-flow join.
                let base = a
                    .helper_bound()
                    .zip(b.helper_bound())
                    .and_then(|(x, y)| table.common_helper(x, y));
                if base.is_none() {
                    if let (Some(left), Some(right)) =
                        (a.exception_type(table), b.exception_type(table))
                    {
                        return left
                            .exception_ancestors()
                            .find(|ty| right.exception_ancestors().any(|parent| parent == *ty))
                            .map(Self::Exception);
                    }
                }
                // Preserve interfaces shared by sibling classes as well as their base.
                let Some(left) = a.interfaces() else {
                    return Some(Self::Reference);
                };
                let mut mask = 0;
                let mut last = 0;
                for (bit, id) in left.entries(table) {
                    if b.implements(id, table) {
                        mask |= bit;
                        last = id;
                    }
                }
                let interfaces = InterfaceSet { mask, ..left };
                Some(match base {
                    Some(base)
                        if interfaces
                            .entries(table)
                            .all(|(_, id)| Self::Helper(base).implements(id, table)) =>
                    {
                        Self::Helper(base)
                    }
                    None if mask == 0 => Self::Reference,
                    None if mask.count_ones() == 1 => Self::Interface(last),
                    _ => Self::Intersection { base, interfaces },
                })
            }
        }
    }
}

#[derive(Clone)]
struct Frame<'a> {
    interfaces: &'a super::InterfaceTable,
    locals: Vec<Option<Kind>>,
    stack: Vec<Kind>,
    needs_super: bool,
}

// A finally subroutine may be shared by callers with different live locals.
// Verify each call chain independently so ret restores the precise continuation.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Location {
    pc: usize,
    callers: Vec<usize>,
}

impl<'a> Frame<'a> {
    fn propagate(
        &self,
        next: usize,
        callers: &[usize],
        states: &mut BTreeMap<Location, Frame<'a>>,
        work: &mut Vec<Location>,
    ) -> Result<()> {
        let location = Location {
            pc: next,
            callers: callers.into(),
        };
        if let Some(prior) = states.get_mut(&location) {
            if prior.stack.len() != self.stack.len() || prior.needs_super != self.needs_super {
                return Err(Error::Encoding);
            }
            let mut changed = false;
            for (a, b) in prior.stack.iter_mut().zip(&self.stack) {
                let merged = a.merge(*b, self.interfaces).ok_or(Error::Encoding)?;
                changed |= merged != *a;
                *a = merged;
            }
            for (a, b) in prior.locals.iter_mut().zip(&self.locals) {
                let merged = a
                    .zip(*b)
                    .and_then(|(lhs, rhs)| lhs.merge(rhs, self.interfaces));
                changed |= merged != *a;
                *a = merged;
            }
            if changed {
                work.push(location);
            }
        } else {
            // Ordinary entries are bounded by the method length. Only jsr can
            // create extra states for the same instruction under different callers.
            if !callers.is_empty() && states.len() >= 8192 {
                return Err(Error::Limit);
            }
            states.insert(location.clone(), self.clone());
            work.push(location);
        }
        Ok(())
    }

    fn pop(&mut self, expected: Kind) -> Result<()> {
        let kind = self.stack.pop().ok_or(Error::Encoding)?;
        if kind == Kind::ErasedReference
            && expected != Kind::Reference
            && Kind::Null.assignable_to(expected, self.interfaces)
        {
            return Err(Error::Unsupported);
        }
        if !kind.assignable_to(expected, self.interfaces) {
            #[cfg(feature = "local-replay")]
            if matches!((kind, expected), (Kind::Helper(_), Kind::Helper(_))) {
                super::replay::helper_type_mismatch();
            }
            return Err(Error::Encoding);
        }
        Ok(())
    }
    fn initialize(&mut self, old: Kind) {
        for value in self.locals.iter_mut().flatten().chain(&mut self.stack) {
            if *value == old {
                *value = match old {
                    Kind::NewPin(_) => Kind::OwnerPin,
                    Kind::NewObject(_) => Kind::Reference,
                    Kind::NewHelper(_, c) if Some(c) == self.interfaces.aid_class => Kind::Aid,
                    Kind::NewHelper(_, c) | Kind::UninitializedHelper(c) => Kind::Helper(c),
                    _ => Kind::This,
                };
            }
        }
    }

    fn receiver(&mut self, owner: MethodType, implicit: bool, write: bool) -> Result<()> {
        let receiver = if implicit {
            self.locals.first().copied().flatten()
        } else {
            self.stack.pop()
        };
        match receiver {
            Some(kind) if kind.assignable_to(owner.into(), self.interfaces) => Ok(()),
            Some(Kind::ErasedReference) => Err(Error::Unsupported),
            // A constructor may assign its own declared fields before super().
            Some(Kind::UninitializedHelper(c)) if write && owner == MethodType::Helper(c) => Ok(()),
            Some(Kind::UninitializedThis) if write && owner == MethodType::This => Ok(()),
            _ => Err(Error::Encoding),
        }
    }
}

impl Program {
    pub(super) fn verify_method(&self, sig: &MethodSignature) -> Result<()> {
        let mut args: Vec<_> = sig.arguments.iter().copied().map(Kind::from).collect();
        if sig.invocation == Invocation::Constructor {
            let Some(receiver @ Kind::This) = args.first_mut() else {
                return Err(Error::Encoding);
            };
            *receiver = Kind::UninitializedThis;
        }
        if let Invocation::HelperConstructor(class) = sig.invocation {
            let receiver = args.first_mut().ok_or(Error::Encoding)?;
            if *receiver != Kind::Helper(class) {
                return Err(Error::Encoding);
            }
            *receiver = Kind::UninitializedHelper(class);
        }
        self.verify_frame(&args, None)?;
        Ok(())
    }

    pub(super) fn verify_lifecycle(&self) -> Result<()> {
        self.verify_frame(&[Kind::This], None)?;
        Ok(())
    }

    pub(super) fn verify_process(&self) -> Result<()> {
        self.verify_frame(&[Kind::This, Kind::Apdu], None)?;
        Ok(())
    }

    pub(crate) fn verify_described_install(&self) -> Result<()> {
        self.verify_frame(&[Kind::Buffer, Kind::Short, Kind::Short], None)?;
        Ok(())
    }

    pub(crate) fn verify_legacy_install(&self, constructor: &Self) -> Result<()> {
        if let Some(arguments) = self.verify_frame(
            &[Kind::Buffer, Kind::Short, Kind::Short],
            Some(constructor.arguments),
        )? {
            constructor.verify_frame(&arguments, None)?;
        }
        Ok(())
    }

    // Only nonsequential entries need a saved frame for a later merge.
    // Linkage has already translated byte offsets to operation indices.
    fn control_flow_targets(&self) -> Vec<bool> {
        let mut targets = vec![false; self.ops.len()];
        for (pc, op) in self.ops.iter().enumerate() {
            match *op {
                Op::Jump(target) | Op::Test(_, target) => targets[target] = true,
                Op::Jsr(target) => {
                    targets[target] = true;
                    if let Some(continuation) = targets.get_mut(pc + 1) {
                        *continuation = true;
                    }
                }
                _ => {}
            }
        }
        for switch in &self.switches {
            targets[switch.default] = true;
            for &target in &switch.targets {
                targets[target] = true;
            }
        }
        for handler in &self.handlers {
            targets[handler.target] = true;
        }
        targets
    }

    fn verify_frame(&self, args: &[Kind], ctor_arity: Option<usize>) -> Result<Option<Vec<Kind>>> {
        if words(args) != self.arguments {
            return Err(Error::Encoding);
        }
        let mut constructor_args: Option<Vec<Kind>> = None;
        let mut states = BTreeMap::new();
        let mut locals = vec![None; self.locals];
        let mut index = 0;
        for &kind in args {
            if kind != Kind::Unused {
                kind.store(&mut locals, index);
            }
            index += kind.words();
        }
        let entry = Location {
            pc: 0,
            callers: Vec::new(),
        };
        states.insert(
            entry.clone(),
            Frame {
                interfaces: &self.interfaces,
                locals,
                stack: Vec::new(),
                needs_super: matches!(
                    args.first(),
                    Some(Kind::UninitializedThis | Kind::UninitializedHelper(_))
                ),
            },
        );
        let mut work = vec![entry];
        let targets = self.control_flow_targets();
        let mut sequential = None;
        while let Some((location, mut frame)) = sequential.take().or_else(|| {
            let location = work.pop()?;
            let frame = states[&location].clone();
            Some((location, frame))
        }) {
            let Location { pc, mut callers } = location;
            for handler in self
                .handlers
                .iter()
                .filter(|handler| handler.range.contains(&pc))
            {
                if self.stack == 0 {
                    return Err(Error::Encoding);
                }
                let mut caught = frame.clone();
                caught.stack.clear();
                caught.stack.push(handler.exception.into());
                for slot in &mut caught.locals {
                    if slot.is_some_and(Kind::uninitialized) {
                        *slot = None;
                    }
                }
                caught.propagate(handler.target, &callers, &mut states, &mut work)?;
            }
            let mut fallthrough = true;
            let mut branch = None;
            let mut cases = &[][..];
            match self.ops[pc] {
                Op::Native(Native::BuildOwnerPin) => {
                    for _ in 0..3 {
                        frame.pop(Kind::Short)?;
                    }
                    frame.stack.push(Kind::Pin);
                }
                ref op @ (Op::New
                | Op::Native(Native::NewPin)
                | Op::NewObject
                | Op::NewHelper { .. }) => {
                    let fresh = match op {
                        Op::Native(Native::NewPin) => Kind::NewPin(pc),
                        Op::NewObject => Kind::NewObject(pc),
                        Op::NewHelper { class, .. } => Kind::NewHelper(pc, *class),
                        _ => Kind::New(pc),
                    };
                    if frame.stack.contains(&fresh) || frame.locals.contains(&Some(fresh)) {
                        return Err(Error::Encoding);
                    }
                    frame.stack.push(fresh);
                }
                Op::InvokeInternal(_, ref signature)
                    if matches!(signature.invocation, Invocation::HelperConstructor(_)) =>
                {
                    let [MethodType::Helper(class), args @ ..] = signature.arguments.as_ref()
                    else {
                        return Err(Error::Encoding);
                    };
                    for ty in args.iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        Kind::NewHelper(_, c) if c == *class => (),
                        Kind::UninitializedHelper(c)
                            if frame.needs_super
                                && (c == *class
                                    || self.interfaces.helper_parents.get(&c) == Some(class)) =>
                        {
                            frame.needs_super = false
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::InvokeLibrary(ref method) => {
                    for ty in method.signature.arguments.iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    if let Some(ty) = method.signature.result {
                        frame.stack.push(ty.into());
                    }
                }
                Op::InvokeInterface(_, _, ref signature)
                | Op::InvokeDependencyStatic(_, _, ref signature)
                | Op::InvokeLibraryVirtual(_, ref signature, _)
                | Op::InvokeDependencySuper(_, _, ref signature)
                | Op::InvokeDependencyVirtual(_, _, ref signature)
                | Op::InvokeHelperVirtual(_, ref signature)
                | Op::InvokeInternal(_, ref signature) => {
                    for ty in signature.arguments.iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    if let Some(ty) = signature.result {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Equals { owner, .. } => {
                    frame.pop(Kind::Reference)?;
                    frame.pop(owner.into())?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::InvokeMulti { token, receiver }) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(receiver.into())?;
                    if token == 0 {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::AppletInstall) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Buffer)?;
                    fallthrough = false;
                }
                Op::Native(Native::AppletShareable { receiver, .. }) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Aid)?;
                    frame.pop(receiver.into())?;
                    frame.stack.push(Kind::Interface(self.interfaces.shareable));
                }
                Op::Native(Native::VirtualApplet { token, local }) => {
                    if token == 7 {
                        frame.pop(Kind::Apdu)?;
                    }
                    frame.pop(if local { Kind::This } else { Kind::Applet })?;
                    if token == 6 {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::Rmi(owner, method, _)) => {
                    use super::rmi::Method;
                    match method {
                        Method::SetInstruction => {
                            frame.pop(Kind::Short)?;
                            frame.pop(Kind::Helper(owner))?;
                        }
                        Method::Process => {
                            frame.pop(Kind::Apdu)?;
                            frame.pop(Kind::Helper(owner))?;
                            frame.stack.push(Kind::Short);
                        }
                        Method::Export | Method::Unexport | Method::ConstructService => {
                            frame.pop(Kind::Interface(
                                self.interfaces.remote_marker.ok_or(Error::Encoding)?,
                            ))?;
                        }
                        Method::ConstructRemote => (),
                    }
                    if matches!(method, Method::ConstructRemote | Method::ConstructService) {
                        let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                        match receiver {
                            Kind::NewHelper(_, class) if class == owner => (),
                            Kind::UninitializedHelper(c)
                                if frame.needs_super
                                    && self.interfaces.helper_parents.get(&c) == Some(&owner) =>
                            {
                                frame.needs_super = false
                            }
                            _ => return Err(Error::Encoding),
                        }
                        frame.initialize(receiver);
                    }
                }
                Op::Native(Native::BasicService(owner, method, _))
                    if method != super::basic_service::Method::Construct =>
                {
                    if method.arity() == 2 {
                        frame.pop(Kind::Short)?;
                    }
                    if method.arity() > 0 {
                        frame.pop(Kind::Apdu)?;
                    }
                    frame.pop(Kind::Helper(owner))?;
                    if method.returns_value() {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::Dispatcher(owner, method))
                    if method != super::dispatcher::Method::Construct =>
                {
                    use super::dispatcher::Method;
                    if method != Method::Process {
                        frame.pop(Kind::Short)?;
                    }
                    frame.pop(if matches!(method, Method::Add | Method::Remove) {
                        Kind::Interface(owner & 0xff00)
                    } else {
                        Kind::Apdu
                    })?;
                    frame.pop(Kind::Helper(owner))?;
                    if method == Method::Dispatch {
                        frame.stack.push(MethodType::Exception.into());
                    }
                }
                Op::Native(Native::BasicService(owner, _, _)) => {
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        Kind::NewHelper(_, c) if c == owner => (),
                        Kind::UninitializedHelper(c)
                            if frame.needs_super
                                && self.interfaces.helper_parents.get(&c) == Some(&owner) =>
                        {
                            frame.needs_super = false;
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::ConstructDependency(owner, _, ref sig, protected) => {
                    for ty in sig.arguments[1..].iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        Kind::NewHelper(_, class) if class == owner && !protected => (),
                        Kind::UninitializedHelper(class)
                            if frame.needs_super
                                && self.interfaces.helper_parent(class) == Some(owner) =>
                        {
                            frame.needs_super = false;
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::Dispatcher(owner, _))
                | Op::ConstructEmptyHelper(owner)
                | Op::ConstructLibrary { owner, .. }
                | Op::Native(Native::ConstructReasonException(owner)) => {
                    if let Op::ConstructLibrary {
                        method: Some(ref method),
                        ..
                    } = self.ops[pc]
                    {
                        for ty in method.signature.arguments[1..].iter().rev() {
                            frame.pop((*ty).into())?;
                        }
                    }
                    if matches!(
                        self.ops[pc],
                        Op::Native(Native::ConstructReasonException(_))
                            | Op::Native(Native::Dispatcher(..))
                    ) {
                        frame.pop(Kind::Short)?;
                    }
                    let protected = matches!(
                        self.ops[pc],
                        Op::ConstructLibrary {
                            protected: true,
                            ..
                        }
                    );
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        // Cross-package protected initialization consumes the subclass's
                        // uninitialized this. A fresh instance of the base requires a public initializer.
                        Kind::NewHelper(_, actual) if actual == owner && !protected => (),
                        Kind::UninitializedHelper(actual)
                            if frame.needs_super
                                && (matches!(
                                    self.ops[pc],
                                    Op::ConstructEmptyHelper(_) | Op::ConstructLibrary { .. }
                                ) && (self.interfaces.java_lang
                                    == Some(owner.to_be_bytes()[0])
                                    || self.interfaces.platform_exception_class(owner)
                                        == Some(super::ExceptionClass::User)
                                    || (crate::cap::engine_slots(
                                        self.interfaces.security_package,
                                        self.interfaces.cipher_class.map(|c| c.to_be_bytes()[0]),
                                        owner,
                                    )
                                    .is_some())
                                    || (self.interfaces.tlv_package
                                        == Some(owner.to_be_bytes()[0])
                                        && owner.to_be_bytes()[1] <= 1)
                                    || self.interfaces.io_exception_class == Some(owner)
                                    || self.interfaces.class_imports.contains_key(&owner))
                                    || matches!(
                                        self.ops[pc],
                                        Op::Native(Native::ConstructReasonException(_))
                                    ) && (self.interfaces.framework
                                        == Some(owner.to_be_bytes()[0])
                                        && super::ExceptionClass::framework(
                                            owner.to_be_bytes()[1],
                                        )
                                        .is_some()
                                        || matches!(
                                            self.interfaces.platform_exception_class(owner),
                                            Some(
                                                super::ExceptionClass::Toolkit
                                                    | super::ExceptionClass::SimView
                                                    | super::ExceptionClass::DateTime
                                                    | super::ExceptionClass::UiccSystem
                                                    | super::ExceptionClass::Suspend
                                                    | super::ExceptionClass::UiccAdmin
                                                    | super::ExceptionClass::Crypto
                                                    | super::ExceptionClass::String
                                                    | super::ExceptionClass::Util
                                                    | super::ExceptionClass::Tlv
                                                    | super::ExceptionClass::UiccAccess
                                            )
                                        )))
                                && self.interfaces.helper_parents.get(&actual) == Some(&owner) =>
                        {
                            frame.needs_super = false;
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::TlvObject(owner, method, _)) => {
                    for ty in method.arguments(owner).rev() {
                        frame.pop(ty.into())?;
                    }
                    if method == super::ber_tag::primitive::Method::Construct {
                        let Some(receiver @ Kind::NewHelper(_, actual)) = frame.stack.pop() else {
                            return Err(Error::Encoding);
                        };
                        if actual != owner {
                            return Err(Error::Encoding);
                        }
                        frame.initialize(receiver);
                    } else if method != super::ber_tag::primitive::Method::Factory {
                        frame.pop(Kind::Helper(owner))?;
                    }
                    frame.stack.extend(method.result(owner).map(Kind::from));
                }
                Op::Native(Native::TagObject(call)) => {
                    for ty in call.arguments().rev() {
                        frame.pop(ty.into())?;
                    }
                    if !call.is_factory() {
                        frame.pop(Kind::Helper(call.owner))?;
                    }
                    frame.stack.extend(call.result().map(Kind::from));
                }
                Op::ConstructObject => {
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        Kind::NewObject(_) => (),
                        Kind::UninitializedHelper(c)
                            if frame.needs_super
                                && !self.interfaces.helper_parents.contains_key(&c) =>
                        {
                            frame.needs_super = false
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::ConstructAid(class)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Buffer)?;
                    let Some(receiver @ Kind::NewHelper(_, owner)) = frame.stack.pop() else {
                        return Err(Error::Encoding);
                    };
                    if owner != class || Some(class) != self.interfaces.aid_class {
                        return Err(Error::Encoding);
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::ConstructPin) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    match receiver {
                        Kind::NewPin(_) => (),
                        Kind::UninitializedHelper(c)
                            if frame.needs_super
                                && self.interfaces.framework.is_some_and(|p| {
                                    self.interfaces.helper_parents.get(&c)
                                        == Some(&u16::from_be_bytes([p, 9]))
                                }) =>
                        {
                            frame.needs_super = false;
                        }
                        _ => return Err(Error::Encoding),
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::Pin(method, receiver))
                | Op::Native(Native::PinSuper(method, receiver)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.pop(receiver.into())?;
                    if method.returns_short() {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::InvokeConstructor {
                    ref signature,
                    delegating,
                    ..
                } => {
                    let [MethodType::This, parameters @ ..] = signature.arguments.as_ref() else {
                        return Err(Error::Encoding);
                    };
                    for ty in parameters.iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    let receiver = frame.stack.pop().ok_or(Error::Encoding)?;
                    if delegating {
                        if !frame.needs_super || receiver != Kind::UninitializedThis {
                            return Err(Error::Encoding);
                        }
                        frame.needs_super = false;
                    } else if !matches!(receiver, Kind::New(_)) {
                        return Err(Error::Encoding);
                    }
                    frame.initialize(receiver);
                }
                Op::Construct => {
                    let count = ctor_arity.ok_or(Error::Encoding)?;
                    let start = super::word_boundary(&frame.stack, count)?;
                    let mut args = frame.stack.split_off(start);
                    let receiver = args[0];
                    if !matches!(receiver, Kind::New(_))
                        || args[1..]
                            .iter()
                            .any(|k| k.uninitialized() || matches!(k, Kind::ReturnAddress(_)))
                    {
                        return Err(Error::Encoding);
                    }
                    args[0] = Kind::UninitializedThis;
                    if let Some(prior) = &mut constructor_args {
                        if prior.len() != args.len() {
                            return Err(Error::Encoding);
                        }
                        for (kind, next) in prior.iter_mut().zip(args) {
                            *kind = kind.merge(next, &self.interfaces).ok_or(Error::Encoding)?;
                        }
                    } else {
                        constructor_args = Some(args);
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::Applet(0)) => {
                    if !frame.needs_super || frame.stack.pop() != Some(Kind::UninitializedThis) {
                        return Err(Error::Encoding);
                    }
                    frame.needs_super = false;
                    frame.initialize(Kind::UninitializedThis);
                }
                Op::Native(Native::Applet(1 | 4)) => frame.pop(Kind::This)?,
                Op::Native(Native::Applet(2)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Buffer)?;
                    frame.pop(Kind::This)?;
                }
                Op::Null => frame.stack.push(Kind::Null),
                Op::Push(_) => frame.stack.push(Kind::Short),
                Op::Load(i, reference) => {
                    let kind = frame.locals[i].ok_or(Error::Encoding)?;
                    if matches!(kind, Kind::Int | Kind::ReturnAddress(_))
                        || reference == (kind == Kind::Short)
                    {
                        return Err(Error::Encoding);
                    }
                    frame.stack.push(kind);
                }
                Op::Store(i, reference) => {
                    let kind = frame.stack.pop().ok_or(Error::Encoding)?;
                    if kind == Kind::Int || reference == (kind == Kind::Short) {
                        return Err(Error::Encoding);
                    }
                    kind.store(&mut frame.locals, i);
                }
                Op::LibraryField { ref field, write } => {
                    let kind = Kind::from(field.ty);
                    if write {
                        frame.pop(kind)?;
                    } else {
                        frame.stack.push(kind);
                    }
                }
                Op::StaticInt { write, .. } => {
                    if write {
                        frame.pop(Kind::Int)?;
                    } else {
                        frame.stack.push(Kind::Int);
                    }
                }
                Op::StaticField { write, ty, .. } => {
                    let kind = Kind::from(ty);
                    if write {
                        frame.pop(kind)?;
                    } else {
                        frame.stack.push(kind);
                    }
                }
                Op::Stack(operation) => operation.apply(&mut frame.stack)?,
                Op::Field {
                    declared_here,
                    owner,
                    implicit,
                    write,
                    ty,
                    ..
                } => {
                    let kind = Kind::from(ty);
                    if write {
                        frame.pop(kind)?;
                    }
                    frame.receiver(owner, implicit, write && declared_here)?;
                    if !write {
                        frame.stack.push(
                            if self.interfaces.stripped_local_reference_fields
                                && owner == MethodType::This
                                && ty == FieldType::Object
                            {
                                Kind::ErasedReference
                            } else {
                                kind
                            },
                        );
                    }
                }
                Op::TypeCheck { target, cast, .. } => {
                    frame.pop(Kind::Reference)?;
                    frame
                        .stack
                        .push(if cast { target.into() } else { Kind::Short });
                }
                Op::Native(Native::GetShareable(interface)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Aid)?;
                    frame.stack.push(Kind::Interface(interface));
                }
                Op::Native(Native::System(3 | 6)) => frame.stack.push(Kind::Aid),
                Op::Native(Native::System(20)) => {
                    frame.pop(Kind::Aid)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::System(11)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Buffer)?;
                    frame.stack.push(Kind::Aid);
                }
                Op::Native(Native::Aid(token)) => {
                    use Kind::{Aid, Buffer, Short};
                    let params: &[Kind] = match token {
                        1 => &[Aid],
                        2 | 4 => &[Buffer, Short, Short],
                        3 => &[Buffer, Short],
                        5 => &[Short, Buffer, Short, Short],
                        _ => return Err(Error::Unsupported),
                    };
                    for &kind in params.iter().rev() {
                        frame.pop(kind)?;
                    }
                    frame.pop(Aid)?;
                    frame.stack.push(Short);
                }
                Op::Native(Native::System(16)) => {
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::System(10 | 24 | 25)) => {
                    frame.pop(Kind::Reference)?;
                    frame.stack.push(Kind::Short);
                }
                Op::NewReferenceArray(component) => {
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::TypedArray(component));
                }
                Op::NewArray { kind, transient } => {
                    if transient {
                        frame.pop(Kind::Short)?;
                    }
                    frame.pop(Kind::Short)?;
                    frame.stack.push(match kind {
                        super::ArrayKind::Byte => Kind::Buffer,
                        super::ArrayKind::Boolean => Kind::BooleanArray,
                        super::ArrayKind::Int => Kind::IntArray,
                        super::ArrayKind::Short => Kind::ShortArray,
                        super::ArrayKind::Reference => Kind::ObjectArray,
                    });
                }
                Op::Native(Native::SensitiveArrays(0)) => frame.pop(Kind::Reference)?,
                Op::Native(Native::SensitiveArrays(1 | 4)) => {
                    frame.pop(Kind::Reference)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::SensitiveArrays(2)) => frame.stack.push(Kind::Short),
                Op::Native(Native::SensitiveArrays(3)) => {
                    for _ in 0..3 {
                        frame.pop(Kind::Short)?;
                    }
                    frame.stack.push(Kind::Reference);
                }
                Op::Native(Native::System(21)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Reference);
                }
                Op::Native(Native::System(22)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::ShortArray)?;
                }
                Op::ArrayWord { kind, write } => {
                    let (array, element) = match kind {
                        super::ArrayKind::Reference => (Kind::ObjectArray, Kind::Reference),
                        super::ArrayKind::Short => (Kind::ShortArray, Kind::Short),
                        super::ArrayKind::Int => (Kind::IntArray, Kind::Int),
                        _ => return Err(Error::Encoding),
                    };
                    if write {
                        frame.pop(element)?;
                    }
                    frame.pop(Kind::Short)?;
                    let element = frame
                        .stack
                        .last()
                        .and_then(|array| array.component(frame.interfaces))
                        .unwrap_or(element);
                    frame.pop(array)?;
                    if !write {
                        frame.stack.push(element);
                    }
                }
                Op::ArrayLength => {
                    if frame.stack.last() == Some(&Kind::ErasedReference) {
                        return Err(Error::Unsupported);
                    }
                    if !matches!(
                        frame.stack.pop(),
                        Some(
                            Kind::BooleanArray
                                | Kind::Buffer
                                | Kind::IntArray
                                | Kind::ShortArray
                                | Kind::ArrayBound(_)
                                | Kind::ArrayIntersection { .. }
                                | Kind::TypedArray(_)
                                | Kind::ObjectArray
                                | Kind::Null
                        )
                    ) {
                        return Err(Error::Encoding);
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::ByteLoad | Op::ByteStore => {
                    let store = matches!(self.ops[pc], Op::ByteStore);
                    if store {
                        frame.pop(Kind::Short)?;
                    }
                    frame.pop(Kind::Short)?;
                    if frame.stack.last() == Some(&Kind::ErasedReference) {
                        return Err(Error::Unsupported);
                    }
                    if !matches!(
                        frame.stack.pop(),
                        Some(Kind::BooleanArray | Kind::Buffer | Kind::Null)
                    ) {
                        return Err(Error::Encoding);
                    }
                    if !store {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Integer(op) => match op {
                    IntegerOp::Push(_) => frame.stack.push(Kind::Int),
                    IntegerOp::Load(i) | IntegerOp::Increment(i, _) => {
                        if frame.locals[i] != Some(Kind::Int) {
                            return Err(Error::Encoding);
                        }
                        if matches!(op, IntegerOp::Load(_)) {
                            frame.stack.push(Kind::Int);
                        }
                    }
                    IntegerOp::Store(i) => {
                        frame.pop(Kind::Int)?;
                        Kind::Int.store(&mut frame.locals, i);
                    }
                    IntegerOp::FromShort => {
                        frame.pop(Kind::Short)?;
                        frame.stack.push(Kind::Int);
                    }
                    IntegerOp::ToByte | IntegerOp::ToShort => {
                        frame.pop(Kind::Int)?;
                        frame.stack.push(Kind::Short);
                    }
                    IntegerOp::Negate => {
                        frame.pop(Kind::Int)?;
                        frame.stack.push(Kind::Int);
                    }
                    IntegerOp::Binary(_) | IntegerOp::Compare => {
                        frame.pop(Kind::Int)?;
                        frame.pop(Kind::Int)?;
                        frame.stack.push(if matches!(op, IntegerOp::Compare) {
                            Kind::Short
                        } else {
                            Kind::Int
                        });
                    }
                },
                Op::Binary(_) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Narrow | Op::Negate => {
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Increment(index, _) => {
                    if frame.locals[index] != Some(Kind::Short) {
                        return Err(Error::Encoding);
                    }
                }
                Op::Switch(index) => {
                    let switch = &self.switches[index];
                    frame.pop(if switch.int_key {
                        Kind::Int
                    } else {
                        Kind::Short
                    })?;
                    branch = Some(switch.default);
                    cases = &switch.targets;
                    fallthrough = false;
                }
                Op::Jsr(target) => {
                    if pc + 1 >= self.ops.len() || callers.iter().any(|&caller| {
                        matches!(self.ops[caller], Op::Jsr(active) if active == target)
                    }) {
                        return Err(Error::Encoding);
                    }
                    callers.push(pc);
                    frame.stack.push(Kind::ReturnAddress(pc + 1));
                    branch = Some(target);
                    fallthrough = false;
                }
                Op::Ret(index) => {
                    let caller = callers.pop().ok_or(Error::Encoding)?;
                    if frame.locals[index] != Some(Kind::ReturnAddress(caller + 1)) {
                        return Err(Error::Encoding);
                    }
                    branch = Some(caller + 1);
                    fallthrough = false;
                }
                Op::Jump(target) => {
                    branch = Some(target);
                    fallthrough = false;
                }
                Op::Test(condition @ 0x66..=0x69, target) => {
                    frame.pop(Kind::Reference)?;
                    if condition >= 0x68 {
                        frame.pop(Kind::Reference)?;
                    }
                    branch = Some(target);
                }
                Op::Test(condition, target) => {
                    frame.pop(Kind::Short)?;
                    if condition >= 0x6a {
                        frame.pop(Kind::Short)?;
                    }
                    branch = Some(target);
                }
                Op::Native(Native::Applet(3 | 6)) => {
                    frame.pop(Kind::This)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::SetCardContentState) | Op::Native(Native::InspectCla(_)) => {
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::GpSecureChannel(class)) => {
                    frame.stack.push(Kind::Interface(class))
                }
                Op::Native(Native::GpSecure(method, class)) => {
                    for &ty in method.args().iter().rev() {
                        frame.pop(ty.into())?;
                    }
                    frame.pop(Kind::Interface(class))?;
                    if !matches!(method, super::gp_secure::Method::Reset) {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::LookupGpEntry(class)) => {
                    frame.pop(Kind::Aid)?;
                    frame.stack.push(Kind::Interface(class));
                }
                Op::Native(Native::GpRegistry(class, method)) => {
                    for &t in method.args().iter().rev() {
                        frame.pop(t.into())?;
                    }
                    frame.pop(Kind::Interface(class))?;
                    if let Some(t) = method.result() {
                        frame.stack.push(t.into());
                    }
                }
                Op::Native(Native::LookupCvm(class))
                | Op::Native(Native::LookupGlobalService(class)) => {
                    frame.pop(Kind::Short)?;
                    if matches!(self.ops[pc], Op::Native(Native::LookupGlobalService(_))) {
                        frame.pop(Kind::Aid)?;
                    }
                    frame.stack.push(Kind::Interface(class));
                }
                Op::Native(Native::SetAtrHistBytes) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Buffer)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::DenyCardLifecycleChange)
                | Op::Native(Native::CardState)
                | Op::Native(Native::CardContentState)
                | Op::Native(Native::ReselectingApplet)
                | Op::Native(Native::InBlockSize)
                | Op::Native(Native::OutBlockSize)
                | Op::Native(Native::Protocol)
                | Op::Native(Native::ClaChannel) => frame.stack.push(Kind::Short),
                Op::Native(Native::Resource(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(method.result().into());
                }
                Op::Native(Native::BerTag(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::String(method)) => {
                    let (_, args) = method.signature().split_last().ok_or(Error::Encoding)?;
                    for ty in args.iter().rev() {
                        frame.pop(match ty {
                            0xb => MethodType::Buffer.into(),
                            0xc => MethodType::ShortArray.into(),
                            _ => Kind::Short,
                        })?;
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::SuciRegistry {
                    package, explicit, ..
                }) => {
                    frame.pop(Kind::Interface(u16::from_be_bytes([package, 0])))?;
                    if explicit {
                        frame.pop(Kind::Aid)?;
                    }
                }
                Op::Native(Native::Geo(call)) => {
                    for i in (0..call.arity()).rev() {
                        frame.pop(call.argument(i).into())?;
                    }
                    if !call.factory() {
                        frame.pop(Kind::Interface(call.owner()))?;
                    }
                    if let Some(ty) = call.result() {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::FileView(class, method)) => {
                    if matches!(
                        method,
                        file_view::Method::Resize | file_view::Method::Create
                    ) {
                        // A CAP which only supplies null need not import uicc.toolkit.
                        let handler = self
                            .interfaces
                            .toolkit_package
                            .map_or(Kind::Null, |package| {
                                Kind::Interface(u16::from_be_bytes([package, 0]))
                            });
                        frame.pop(handler)?;
                    } else {
                        for &ty in method.args().iter().rev() {
                            frame.pop(ty.into())?;
                        }
                    }
                    if method.factory() {
                        frame.stack.push(Kind::Interface(class));
                    } else {
                        frame.pop(Kind::Interface(class))?;
                        if matches!(
                            method,
                            file_view::Method::Status
                                | file_view::Method::SelectFcp
                                | file_view::Method::ReadBinary
                                | file_view::Method::ReadRecord
                                | file_view::Method::Increase
                                | file_view::Method::SimIncrease
                                | file_view::Method::SimSeek
                                | file_view::Method::SearchRecord
                        ) {
                            frame.stack.push(Kind::Short);
                        }
                    }
                }
                Op::Native(Native::Registry(class, method)) => {
                    if matches!(
                        method,
                        registry::Method::RegisterView | registry::Method::DeregisterView
                    ) {
                        frame.pop(
                            self.interfaces
                                .file_view_class
                                .map_or(Kind::Null, Kind::Interface),
                        )?;
                        frame.pop(Kind::Short)?;
                    } else {
                        for &ty in method.args().iter().rev() {
                            frame.pop(ty.into())?;
                        }
                    }
                    if method == registry::Method::Entry {
                        frame.stack.push(Kind::Interface(class));
                    } else {
                        frame.pop(Kind::Interface(class))?;
                        if matches!(
                            method,
                            registry::Method::IsSet
                                | registry::Method::GetPoll
                                | registry::Method::InitMenu
                                | registry::Method::AllocateTimer
                                | registry::Method::AllocateService
                        ) {
                            frame.stack.push(Kind::Short);
                        }
                    }
                }
                Op::Native(Native::Handler(call)) => {
                    for &ty in call.args().iter().rev() {
                        frame.pop(ty.into())?;
                    }
                    if !call.factory() {
                        frame.pop(Kind::Interface(call.owner))?;
                    }
                    if let Some(ty) = call.result() {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::SuspendUtil(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::TerminalProfile(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::Intx(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(method.result().into());
                }
                Op::Native(Native::ArrayLogic(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::Uptime(owner)) => {
                    frame.pop(Kind::Helper(owner))?;
                }
                Op::Native(Native::Duration(owner, method)) => {
                    for ty in method.arguments(owner).rev() {
                        frame.pop(ty.into())?;
                    }
                    frame.stack.push(method.result(owner).into());
                }
                Op::Native(Native::Counter(owner, method)) => {
                    for ty in method.arguments(owner).rev() {
                        frame.pop(ty.into())?;
                    }
                    frame.stack.push(method.result(owner).into());
                }
                Op::Native(Native::Signature(owner, method, _)) => {
                    for ty in method.arguments(owner).rev() {
                        frame.pop(ty.into())?;
                    }
                    if let Some(ty) = method.result(owner) {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::Cipher(call)) => {
                    for ty in call.arguments().rev() {
                        frame.pop(ty.into())?;
                    }
                    if !call.factory() {
                        frame.pop(Kind::Helper(call.class))?;
                    }
                    if let Some(ty) = call.result() {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::SecretKey(owner, method, _)) => {
                    for ty in method.args().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    if !method.builds() {
                        frame.pop(Kind::Interface(owner))?;
                    }
                    if let Some(ty) = method.result(owner) {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::BigNumber(owner, method)) => {
                    for ty in method.arguments(owner).rev() {
                        frame.pop(ty.into())?;
                    }
                    if method == super::big_number::Method::Construct {
                        let Some(receiver @ Kind::NewHelper(_, actual)) = frame.stack.pop() else {
                            return Err(Error::Encoding);
                        };
                        if actual != owner {
                            return Err(Error::Encoding);
                        }
                        frame.initialize(receiver);
                    } else {
                        frame.pop(Kind::Helper(owner))?;
                    }
                    if method.returns_value() {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::AssertResult(method)) => {
                    if let Some(ty) = method.argument() {
                        frame.pop(ty.into())?;
                    }
                }
                Op::Native(Native::Math(method)) => {
                    for ty in method.arguments().iter().rev() {
                        frame.pop((*ty).into())?;
                    }
                    if method.returns_value() {
                        frame.stack.push(Kind::Short);
                    }
                }
                Op::Native(Native::Security(method, receiver, _)) => {
                    for (index, ty) in method.arguments().iter().enumerate().rev() {
                        let ty = if index == 0 && !method.is_static() {
                            receiver.unwrap_or(*ty)
                        } else {
                            *ty
                        };
                        frame.pop(ty.into())?;
                    }
                    if let Some(ty) = method.result() {
                        frame.stack.push(ty.into());
                    }
                }
                Op::Native(Native::WaitExtension) => (),
                Op::Native(Native::CurrentApdu) => frame.stack.push(Kind::Apdu),
                Op::Native(Native::PrioritizedHandlerAvailable) => frame.stack.push(Kind::Short),
                Op::Native(Native::CurrentBuffer) | Op::Native(Native::UiccVolatileArray) => {
                    frame.stack.push(Kind::Buffer)
                }
                Op::Native(Native::Apdu(1)) => {
                    frame.pop(Kind::Apdu)?;
                    frame.stack.push(Kind::Buffer);
                }
                Op::Native(Native::Apdu(3)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Apdu)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::Apdu(2 | 6 | 7 | 10..=17)) => {
                    frame.pop(Kind::Apdu)?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::Apdu(9)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Apdu)?;
                }
                Op::Native(Native::Apdu(token @ (4 | 5 | 8))) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    if token == 5 {
                        frame.pop(Kind::Buffer)?;
                    }
                    frame.pop(Kind::Apdu)?;
                }
                Op::Native(Native::Util(token)) => {
                    use Kind::{Buffer, Short};
                    let args: &[Kind] = match token {
                        0..=2 => &[Buffer, Short, Buffer, Short, Short],
                        3 | 7 => &[Buffer, Short, Short, Short],
                        4 => &[Buffer, Short],
                        5 => &[Short, Short],
                        6 => &[Buffer, Short, Short],
                        _ => return Err(Error::Unsupported),
                    };
                    for kind in args.iter().rev() {
                        frame.pop(*kind)?;
                    }
                    frame.stack.push(Short);
                }
                Op::Native(Native::System(0..=2 | 18)) => (),
                Op::Native(Native::System(5 | 7..=9 | 17 | 19)) => frame.stack.push(Kind::Short),
                Op::Throw => {
                    frame.pop(Kind::Exception(MethodType::Throwable))?;
                    fallthrough = false;
                }
                Op::Native(Native::FrameworkReason {
                    owner, write: true, ..
                }) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(owner.into())?;
                }
                Op::Native(Native::FrameworkReason {
                    owner,
                    write: false,
                    ..
                }) => {
                    frame.pop(owner.into())?;
                    frame.stack.push(Kind::Short);
                }
                Op::Native(Native::UnavailableSharedDomainKey(key)) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Interface(key))?;
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Interface(key));
                }
                Op::Native(Native::UnavailableCryptoFactory { result }) => {
                    frame.pop(Kind::Short)?;
                    frame.pop(Kind::Short)?;
                    frame.stack.push(Kind::Helper(result));
                }
                Op::Native(Native::UnavailableKeyPairConstructor { class, from_keys }) => {
                    if from_keys {
                        let [package, _] = class.to_be_bytes();
                        for key in [2, 3] {
                            frame.pop(Kind::Interface(u16::from_be_bytes([package, key])))?;
                        }
                    } else {
                        frame.pop(Kind::Short)?;
                        frame.pop(Kind::Short)?;
                    }
                    let Some(receiver @ Kind::NewHelper(_, owner)) = frame.stack.pop() else {
                        return Err(Error::Encoding);
                    };
                    if owner != class {
                        return Err(Error::Encoding);
                    }
                    frame.initialize(receiver);
                }
                Op::Native(Native::Raise(_)) => {
                    frame.pop(Kind::Short)?;
                    fallthrough = false;
                }
                Op::Return(result) => {
                    if let Some(ty) = result {
                        frame.pop(ty.into())?;
                    }
                    if frame.needs_super {
                        return Err(Error::Encoding);
                    }
                    fallthrough = false;
                }
                _ => return Err(Error::Unsupported),
            }
            if words(&frame.stack) > self.stack {
                return Err(Error::Encoding);
            }
            for next in branch.into_iter().chain(cases.iter().copied()) {
                if next >= self.ops.len() {
                    return Err(Error::Encoding);
                }
                // JCVM §7.5.55 requires initialization before branching backward
                // with a live reference to an object allocated in this frame.
                if next <= pc
                    && frame
                        .locals
                        .iter()
                        .flatten()
                        .chain(&frame.stack)
                        .any(|kind| {
                            matches!(
                                kind,
                                Kind::New(_)
                                    | Kind::NewPin(_)
                                    | Kind::NewObject(_)
                                    | Kind::NewHelper(_, _)
                            )
                        })
                {
                    return Err(Error::Encoding);
                }
                frame.propagate(next, &callers, &mut states, &mut work)?;
            }
            if fallthrough {
                let next = pc + 1;
                if *targets.get(next).ok_or(Error::Encoding)? {
                    frame.propagate(next, &callers, &mut states, &mut work)?;
                } else {
                    sequential = Some((Location { pc: next, callers }, frame));
                }
            }
        }
        Ok(constructor_args)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FieldType, Handler, Shared, StackOp};
    use super::*;

    fn signature(arguments: &[MethodType]) -> MethodSignature {
        MethodSignature {
            invocation: Invocation::Constructor,
            arguments: arguments.into(),
            result: None,
        }
    }

    fn call(delegating: bool) -> Op {
        Op::InvokeConstructor {
            method: 0,
            signature: signature(&[MethodType::This, MethodType::Short]),
            delegating,
        }
    }

    fn program(ops: Vec<Op>, arguments: usize) -> Program {
        Program {
            interfaces: Default::default(),
            handlers: vec![],
            internal_methods: Default::default(),
            peer_callable: false,
            arguments,
            ops,
            switches: vec![],
            locals: arguments + 1,
            stack: 3,
        }
    }

    #[test]
    fn unused_argument_reserves_a_local_but_does_not_initialize_it() {
        let sig = MethodSignature {
            invocation: Invocation::Static,
            arguments: Shared::from([MethodType::Unused, MethodType::Short]),
            result: Some(MethodType::Short),
        };
        let ret = || Op::Return(Some(MethodType::Short));
        let read = |index| program(vec![Op::Load(index, false), ret()], 2).verify_method(&sig);
        assert_eq!(read(1), Ok(()));
        assert_eq!(read(0), Err(Error::Encoding));
        let assigned = program(
            vec![Op::Push(1), Op::Store(0, false), Op::Load(0, false), ret()],
            2,
        );
        assert_eq!(assigned.verify_method(&sig), Ok(()));
        for kind in [Kind::Short, Kind::Null, Kind::Reference] {
            assert!(!kind.assignable_to(Kind::Unused, &assigned.interfaces));
        }
    }

    #[test]
    fn internal_calls_require_compatible_helper_classes() {
        let callee = MethodSignature {
            invocation: Invocation::Static,
            arguments: Shared::from([MethodType::Helper(7)]),
            result: None,
        };
        let caller = program(
            vec![
                Op::Load(0, true),
                Op::InvokeInternal(0, callee),
                Op::Return(None),
            ],
            1,
        );
        assert!(caller.verify_frame(&[Kind::Helper(7)], None).is_ok());
        assert!(matches!(
            caller.verify_frame(&[Kind::Helper(9)], None),
            Err(Error::Encoding)
        ));
    }

    #[test]
    fn exceptions_from_different_branches_can_be_rethrown() {
        let service = 0x8007;
        let mut check = program(
            vec![
                Op::Push(0),
                Op::Test(0x60, 4),
                Op::Load(0, true),
                Op::Jump(5),
                Op::Load(1, true),
                Op::Throw,
            ],
            2,
        );
        check.interfaces = InterfaceTable {
            service_exception_class: Some(service),
            ..Default::default()
        }
        .into();
        let allocated = Kind::Helper(service);
        let provided = Kind::Exception(MethodType::IsoException);
        for args in [[allocated, provided], [provided, allocated]] {
            assert!(check.verify_frame(&args, None).is_ok());
            assert!(
                args[0].merge(args[1], &check.interfaces)
                    == Some(Kind::Exception(MethodType::CardRuntimeException))
            );
        }
        assert!(check
            .verify_frame(&[allocated, Kind::Reference], None)
            .is_err());
    }

    #[test]
    fn local_io_and_remote_exceptions_join_at_io_exception_in_either_order() {
        let (child, io, remote) = (4, 0x8200, 0x8301);
        let table = InterfaceTable {
            java_lang: Some(0x81),
            io_exception_class: Some(io),
            remote_exception_class: Some(remote),
            helper_parents: [(child, io)].into(),
            ..Default::default()
        };
        for (a, b) in [(child, remote), (remote, child)] {
            let joined = Kind::Helper(a).merge(Kind::Helper(b), &table).unwrap();
            assert!(joined.assignable_to(Kind::Helper(io), &table));
            assert!(joined.assignable_to(Kind::Exception(MethodType::Exception), &table));
            assert!(!joined.assignable_to(Kind::Exception(MethodType::RuntimeException), &table));
            assert!(!joined.assignable_to(Kind::Helper(child), &table));
        }
    }

    #[test]
    fn remote_exception_join_without_io_import_retains_the_java_lang_class() {
        let (child, exception, remote) = (4, 0x8102, 0x8301);
        let table = InterfaceTable {
            java_lang: Some(0x81),
            remote_exception_class: Some(remote),
            helper_parents: [(child, exception)].into(),
            ..Default::default()
        };
        for (left, right) in [(remote, child), (child, remote)] {
            assert_eq!(table.common_helper(left, right), Some(exception));
        }
    }

    #[test]
    fn vm_exception_type_does_not_satisfy_an_imported_subclass_bound() {
        let signal = 0x8200;
        let table = InterfaceTable {
            java_lang: Some(0x81),
            class_imports: [(
                signal,
                crate::Shared::new(super::super::LibraryClass {
                    lang_parent: 3,
                    ..Default::default()
                }),
            )]
            .into(),
            ..Default::default()
        };
        let arithmetic = Kind::Exception(MethodType::ArithmeticException);
        assert!(arithmetic.assignable_to(Kind::Helper(0x8103), &table));
        assert!(!arithmetic.assignable_to(Kind::Helper(signal), &table));
        assert!(Kind::Helper(signal).assignable_to(Kind::Helper(0x8103), &table));
        for (left, right) in [(signal, 0x8109), (0x8109, signal)] {
            assert_eq!(table.common_helper(left, right), Some(0x8103));
        }
    }

    #[test]
    fn exception_join_retains_the_shared_interface_and_java_lang_base() {
        let (left, right, interface) = (4, 8, 12);
        let table = InterfaceTable {
            java_lang: Some(0x81),
            helper_parents: [(left, 0x8102), (right, 0x8103)].into(),
            implementations: [
                ((Some(left), interface), vec![]),
                ((Some(right), interface), vec![]),
            ]
            .into(),
            ..Default::default()
        };
        for (a, b) in [(left, right), (right, left)] {
            let joined = Kind::Helper(a).merge(Kind::Helper(b), &table).unwrap();
            assert!(joined.assignable_to(Kind::Interface(interface), &table));
            assert!(joined.assignable_to(Kind::Exception(MethodType::Exception), &table));
            assert!(!joined.assignable_to(Kind::Exception(MethodType::RuntimeException), &table));
        }
    }

    #[test]
    fn joins_preserve_every_interface_shared_by_all_paths() {
        let mut interfaces = InterfaceTable::default();
        interfaces.parents.extend([(2, vec![1]), (3, vec![1])]);
        for (class, ids) in [
            (None, &[1, 2, 3, 4][..]),
            (Some(5), &[1, 2, 3][..]),
            (Some(6), &[1, 2][..]),
        ] {
            for id in ids {
                interfaces.implementations.insert((class, *id), vec![]);
            }
        }

        let mut check = program(
            vec![
                Op::Push(0),
                Op::Test(0x60, 4),
                Op::Load(0, true),
                Op::Jump(5),
                Op::Load(1, true),
                Op::Store(2, true),
                Op::Load(2, true),
                Op::InvokeInterface(
                    2,
                    0,
                    MethodSignature {
                        invocation: Invocation::Virtual(0),
                        arguments: [MethodType::Interface(2)].into(),
                        result: None,
                    },
                ),
                Op::Load(2, true),
                Op::InvokeInterface(
                    3,
                    0,
                    MethodSignature {
                        invocation: Invocation::Virtual(0),
                        arguments: [MethodType::Interface(3)].into(),
                        result: None,
                    },
                ),
                Op::Return(None),
            ],
            2,
        );
        check.interfaces = interfaces.into();
        for (a, b) in [(Kind::This, Kind::Helper(5)), (Kind::Helper(5), Kind::This)] {
            assert!(check.verify_frame(&[a, b], None).is_ok());
            let both = a.merge(b, &check.interfaces).unwrap();
            assert!(both.implements(1, &check.interfaces));
            assert!(!both.implements(4, &check.interfaces));
            let three = both.merge(Kind::Helper(6), &check.interfaces).unwrap();
            assert!(three.implements(2, &check.interfaces));
            assert!(!three.implements(3, &check.interfaces));
            assert!(three.merge(both, &check.interfaces) == Some(three));
        }
        assert!(check
            .verify_frame(&[Kind::This, Kind::Helper(6)], None)
            .is_err());
    }

    #[test]
    fn sibling_arrays_retain_common_component_interfaces_at_a_join() {
        let table = InterfaceTable {
            array_components: [
                (4, MethodType::Helper(4)),
                (8, MethodType::Helper(8)),
                (12, MethodType::Interface(12)),
                (16, MethodType::Interface(16)),
            ]
            .into(),
            implementations: [
                ((Some(4), 12), vec![]),
                ((Some(4), 16), vec![]),
                ((Some(8), 12), vec![]),
                ((Some(8), 16), vec![]),
            ]
            .into(),
            ..Default::default()
        };
        for (left, right) in [(4, 8), (8, 4)] {
            let joined = Kind::TypedArray(left)
                .merge(Kind::TypedArray(right), &table)
                .unwrap();
            for id in [12, 16] {
                assert!(joined.assignable_to(Kind::TypedArray(id), &table));
                assert!(joined
                    .component(&table)
                    .unwrap()
                    .assignable_to(Kind::Interface(id), &table));
            }
            assert!(!joined.assignable_to(Kind::TypedArray(left), &table));
        }
    }

    #[test]
    fn alternate_owner_pin_implementations_keep_the_common_pin_interface() {
        let check = program(
            vec![
                Op::Push(0),
                Op::Test(0x60, 4),
                Op::Load(0, true),
                Op::Jump(5),
                Op::Load(1, true),
                Op::Native(Native::Pin(
                    super::super::PinMethod::Remaining,
                    MethodType::Pin,
                )),
                Op::Return(Some(MethodType::Short)),
            ],
            2,
        );
        for other in [Kind::ExtendedPin, Kind::PredecrementPin] {
            for args in [[Kind::OwnerPin, other], [other, Kind::OwnerPin]] {
                assert!(check.verify_frame(&args, None).is_ok());
            }
        }
        assert!(check
            .verify_frame(&[Kind::OwnerPin, Kind::Aid], None)
            .is_err());
    }

    #[test]
    fn sibling_helpers_join_at_their_nearest_common_class() {
        let mut table = InterfaceTable::default();
        table.helper_parents.extend([(4, 2), (6, 4), (8, 4)]);
        for (a, b) in [(6, 8), (8, 6)] {
            assert!(Kind::Helper(a).merge(Kind::Helper(b), &table) == Some(Kind::Helper(4)));
            assert!(!Kind::Helper(a).assignable_to(Kind::Helper(b), &table));
            assert!(Kind::Helper(a).assignable_to(Kind::Helper(2), &table));
        }
    }

    #[test]
    fn sibling_join_keeps_only_class_and_interface_bounds_shared_by_every_path() {
        let mut table = InterfaceTable::default();
        table.helper_parents.extend([(2, 1), (3, 1), (4, 1)]);
        for (class, interfaces) in [(2, &[5, 6][..]), (3, &[5]), (7, &[5])] {
            for &interface in interfaces {
                table
                    .implementations
                    .insert((Some(class), interface), vec![]);
            }
        }

        let lhs = Kind::Helper(2);
        let rhs = Kind::Helper(3);
        let base = Kind::Helper(1);
        for (a, b) in [(lhs, rhs), (rhs, lhs)] {
            let joined = a.merge(b, &table).unwrap();
            assert!(joined.assignable_to(base, &table));
            assert!(joined.assignable_to(Kind::Interface(5), &table));
            assert!(!joined.assignable_to(Kind::Interface(6), &table));
            assert!(!joined.assignable_to(lhs, &table));
            assert!(lhs.assignable_to(joined, &table));
            assert!(!Kind::Helper(4).assignable_to(joined, &table));
            assert!(!Kind::Helper(7).assignable_to(joined, &table));
            assert!(joined.merge(Kind::Helper(4), &table) == Some(base));
            assert!(joined.merge(Kind::Helper(7), &table) == Some(Kind::Interface(5)));
        }
    }

    #[test]
    fn protected_library_initializer_consumes_only_uninitialized_subclass_this() {
        let base = 0x8100;
        let child = 7;
        let table = Shared::new(InterfaceTable {
            helper_parents: [(child, base)].into(),
            class_imports: [(base, Shared::default())].into(),
            ..Default::default()
        });
        for protected in [false, true] {
            for init in [
                Op::ConstructLibrary {
                    owner: base,
                    method: None,
                    protected,
                },
                Op::ConstructDependency(
                    base,
                    0,
                    MethodSignature {
                        invocation: Invocation::HelperConstructor(base),
                        arguments: [MethodType::Helper(base)].into(),
                        result: None,
                    },
                    protected,
                ),
            ] {
                let mut caller = program(vec![Op::Load(0, true), init, Op::Return(None)], 1);
                caller.interfaces = table.clone();
                assert!(caller
                    .verify_frame(&[Kind::UninitializedHelper(child)], None)
                    .is_ok());
                assert_eq!(
                    caller
                        .verify_frame(&[Kind::NewHelper(0, base)], None)
                        .is_ok(),
                    !protected
                );
                assert!(caller.verify_frame(&[Kind::Helper(child)], None).is_err());
                assert!(caller
                    .verify_frame(&[Kind::UninitializedHelper(9)], None)
                    .is_err());
            }
        }
    }

    #[test]
    fn helper_constructor_initializes_only_its_own_new_reference() {
        let call = Op::InvokeInternal(
            0,
            MethodSignature {
                invocation: Invocation::HelperConstructor(7),
                arguments: [MethodType::Helper(7)].into(),
                result: None,
            },
        );
        for (class, valid) in [(7, true), (8, false)] {
            let allocate = program(
                vec![
                    Op::NewHelper { class, slots: 1 },
                    call.clone(),
                    Op::Return(None),
                ],
                2,
            );
            assert_eq!(allocate.verify_process().is_ok(), valid);
        }
        let call_on_initialized = program(vec![Op::Load(0, true), call, Op::Return(None)], 1);
        assert!(call_on_initialized
            .verify_frame(&[Kind::Helper(7)], None)
            .is_err());
    }

    #[test]
    fn exact_class_field_store_rejects_a_supertype_without_checkcast() {
        let store = Op::Field {
            declared_here: true,
            owner: MethodType::This,
            index: 0,
            implicit: true,
            write: true,
            ty: FieldType::This,
        };
        let body = program(vec![Op::Load(1, true), store, Op::Return(None)], 2);
        assert!(body.verify_frame(&[Kind::This, Kind::This], None).is_ok());
        assert!(body.verify_frame(&[Kind::This, Kind::Null], None).is_ok());
        assert_eq!(
            body.verify_frame(&[Kind::This, Kind::Applet], None).err(),
            Some(Error::Encoding)
        );
    }

    #[test]
    fn reference_array_stores_require_an_initialized_reference_and_array() {
        let store = program(
            vec![
                Op::Load(0, true),
                Op::Push(0),
                Op::Load(1, true),
                Op::ArrayWord {
                    kind: crate::jcvm::ArrayKind::Reference,
                    write: true,
                },
                Op::Return(None),
            ],
            2,
        );
        for (receiver, value, valid) in [
            (Kind::ObjectArray, Kind::This, true),
            (Kind::ObjectArray, Kind::ShortArray, true),
            (Kind::ObjectArray, Kind::ObjectArray, true),
            (Kind::ObjectArray, Kind::Null, true),
            (Kind::ObjectArray, Kind::Short, false),
            (Kind::ObjectArray, Kind::NewObject(1), false),
            (Kind::ObjectArray, Kind::ReturnAddress(1), false),
            (Kind::Reference, Kind::This, false),
            (Kind::ShortArray, Kind::This, false),
        ] {
            assert_eq!(store.verify_frame(&[receiver, value], None).is_ok(), valid);
        }
    }

    #[test]
    fn allocation_must_be_initialized_before_a_backward_branch() {
        let pending = program(
            vec![
                Op::NewObject,
                Op::Store(2, true),
                Op::Push(0),
                Op::Test(0x60, 2),
                Op::Load(2, true),
                Op::ConstructObject,
                Op::Return(None),
            ],
            2,
        );
        assert_eq!(pending.verify_process(), Err(Error::Encoding));
        let initialized = program(
            vec![
                Op::NewObject,
                Op::ConstructObject,
                Op::Push(0),
                Op::Test(0x60, 2),
                Op::Return(None),
            ],
            2,
        );
        assert_eq!(initialized.verify_process(), Ok(()));
    }

    #[test]
    fn reference_array_element_requires_a_cast_before_array_use() {
        let read = program(
            vec![
                Op::Load(0, true),
                Op::Push(0),
                Op::ArrayWord {
                    kind: crate::jcvm::ArrayKind::Reference,
                    write: false,
                },
                Op::ArrayLength,
                Op::Stack(StackOp::Pop(1)),
                Op::Return(None),
            ],
            1,
        );
        // Even an Object[] element that actually holds an array requires a cast.
        assert_eq!(
            read.verify_frame(&[Kind::ObjectArray], None).err(),
            Some(Error::Encoding)
        );
    }

    #[test]
    fn object_field_requires_an_initialized_reference_and_a_cast_before_array_use() {
        let field = |write| Op::Field {
            declared_here: true,
            owner: MethodType::This,
            index: 0,
            implicit: true,
            write,
            ty: FieldType::Object,
        };
        for (operand, valid) in [
            (Op::Null, true),
            (Op::Load(0, true), true),
            (Op::Load(1, true), true),
            (Op::Native(Native::NewPin), false),
            (Op::Push(0), false),
        ] {
            let method = program(vec![operand, field(true), Op::Return(None)], 2);
            assert_eq!(method.verify_process().is_ok(), valid);
        }
        let mut ops = vec![
            field(false),
            Op::ArrayLength,
            Op::Stack(StackOp::Pop(1)),
            Op::Return(None),
        ];
        assert_eq!(
            program(ops.clone(), 2).verify_process(),
            Err(Error::Encoding)
        );
        let mut stripped = program(ops.clone(), 2);
        stripped.interfaces = InterfaceTable {
            stripped_local_reference_fields: true,
            ..InterfaceTable::default()
        }
        .into();
        assert_eq!(stripped.verify_process(), Err(Error::Unsupported));
        ops.insert(
            1,
            Op::TypeCheck {
                applet_class: None,
                target: MethodType::Buffer,
                cast: true,
            },
        );
        assert!(program(ops, 2).verify_process().is_ok());
    }

    #[test]
    fn described_install_checks_the_selected_constructor_signature_and_receiver() {
        for (receiver, argument, valid) in [
            (Op::New, Op::Push(7), true),
            (Op::New, Op::Null, false),
            (Op::Null, Op::Push(7), false),
            (Op::Native(Native::NewPin), Op::Push(7), false),
        ] {
            let installer = program(vec![receiver, argument, call(false), Op::Return(None)], 3);
            assert_eq!(installer.verify_described_install().is_ok(), valid);
        }
    }

    #[test]
    fn delegation_initializes_aliases_only_on_normal_return() {
        let sig = signature(&[MethodType::This]);
        // Save an alias, call this(short), then use the saved reference.
        let mut ctor = program(
            vec![
                Op::Load(0, true),
                Op::Store(1, true),
                Op::Load(1, true),
                Op::Push(7),
                call(true),
                Op::Load(1, true),
                Op::Native(Native::Applet(1)),
                Op::Return(None),
                Op::Throw,
            ],
            1,
        );
        ctor.handlers.push(Handler {
            exception: MethodType::Exception,
            range: 4..5,
            target: 8,
        });
        assert!(ctor.verify_method(&sig).is_ok());

        // If this(short) throws, the handler may rethrow; returning or
        // invoking the constructor again through the saved alias is invalid.
        ctor.ops[8] = Op::Stack(StackOp::Pop(1));
        ctor.ops.push(Op::Return(None));
        assert_eq!(ctor.verify_method(&sig), Err(Error::Encoding));
        ctor.ops.pop();
        ctor.ops
            .extend([Op::Load(1, true), Op::Push(9), call(true), Op::Return(None)]);
        assert_eq!(ctor.verify_method(&sig), Err(Error::Encoding));

        for ops in [
            vec![Op::Return(None)],
            vec![
                Op::Load(0, true),
                Op::Push(7),
                call(false),
                Op::Return(None),
            ],
            vec![
                Op::Load(0, true),
                Op::Native(Native::Applet(0)),
                Op::Load(0, true),
                Op::Push(7),
                call(true),
                Op::Return(None),
            ],
        ] {
            assert_eq!(program(ops, 1).verify_method(&sig), Err(Error::Encoding));
        }
    }
}
