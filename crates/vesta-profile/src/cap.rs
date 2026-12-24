//! Link compact CAP components carried by SAIP loadBlockObject.
mod components;
mod descriptors;
mod framework_api;
mod gp_api;
mod library;
mod remote;
mod scalar_library;
mod security_api;
mod stripped_applets;
mod stripped_interfaces;

use super::{application::LoadPackage, Error, Result};
use crate::jcvm::security::OneShotKind;
use crate::jcvm::{
    Entry, Imports, InterfaceTable, Invocation, Linkage, MethodSignature, MethodType, Program,
};
use crate::Shared;
use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use components::{applet_entries, parse_components, Components, PackageHeader};
pub use components::{check_import_access, load_file_module_aids};
use descriptors::{check_descriptors, DescribedFields, MemberAccess};

fn bytes<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, tail) = input.split_at_checked(n).ok_or(Error::Encoding)?;
    *input = tail;
    Ok(head)
}
fn fixed<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (value, tail) = input.split_first_chunk().ok_or(Error::Encoding)?;
    *input = tail;
    Ok(*value)
}

fn word(input: &mut &[u8]) -> Result<usize> {
    Ok(usize::from(u16::from_be_bytes(fixed(input)?)))
}

fn double_word(input: &mut &[u8]) -> Result<usize> {
    usize::try_from(u32::from_be_bytes(fixed(input)?)).map_err(|_| Error::Encoding)
}

// JCVM §6.8. Validate the wire format even for constants unused by bytecode.
fn constant_pool(mut input: &[u8], import_count: u8) -> Result<&[[u8; 4]]> {
    let count = word(&mut input)?;
    let (entries, tail) = input.as_chunks::<4>();
    if !tail.is_empty() || entries.len() != count {
        return Err(Error::Encoding);
    }
    for &[tag, first, class_token, last] in entries {
        let external = first & 0x80 != 0;
        if !(1..=6).contains(&tag)
            || (tag == 1 && last != 0)
            || (tag >= 5 && !external && first != 0)
            || (external && ((first & 0x7f) >= import_count || class_token == 0xff))
            || (external && matches!(tag, 3 | 4) && last & 0x80 != 0)
        {
            return Err(Error::Encoding);
        }
    }
    Ok(entries)
}

/// Compact CAP 2.3 uses extended component and resource lengths (JCVM §6.16).
fn static_resources(mut input: &[u8]) -> Result<BTreeMap<u16, Shared<[u8]>>> {
    let count = word(&mut input)?;
    if count == 0 {
        return Err(Error::Encoding);
    }
    let mut directory = bytes(&mut input, count * 6)?;
    let mut resources = BTreeMap::new();
    while !directory.is_empty() {
        let id = u16::from_be_bytes(fixed(&mut directory)?);
        let size = double_word(&mut directory)?;
        if size > i16::MAX as usize {
            return Err(Error::Encoding);
        }
        let data = bytes(&mut input, size)?;
        if resources.insert(id, Shared::from(data)).is_some() {
            return Err(Error::Conflict);
        }
    }
    if !input.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(resources)
}
fn aid<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = bytes(input, 1)?[0];
    if !(5..=16).contains(&n) {
        return Err(Error::Encoding);
    }
    bytes(input, n.into())
}

// VM spec 6.10.3. All offsets are relative to the Method component body.
fn exception_handlers<'a>(methods: &'a [u8], pool: &[[u8; 4]]) -> Result<Cow<'a, [[u8; 8]]>> {
    let mut input = methods;
    let count = usize::from(bytes(&mut input, 1)?[0]);
    let handlers = bytes(&mut input, 8 * count)?.as_chunks::<8>().0;
    let mut canonical = Cow::Borrowed(handlers);
    let first_method = methods.len() - input.len();
    let mut previous = 0;
    for (i, &[a, b, c, d, e, f, g, h]) in handlers.iter().enumerate() {
        let start = usize::from(u16::from_be_bytes([a, b]));
        let length = usize::from(u16::from_be_bytes([c, d]) & 0x7fff);
        let target = usize::from(u16::from_be_bytes([e, f]));
        let catch = usize::from(u16::from_be_bytes([g, h]));
        if length == 0
            || start < first_method
            || start + length > methods.len()
            || !(first_method..methods.len()).contains(&target)
            || target < previous
            || (catch != 0 && !matches!(pool.get(catch), Some([1, _, _, 0])))
        {
            return Err(Error::Encoding);
        }
        // JCVM §6.10.3 defines stop_bit from the succeeding active ranges.
        // Canonicalize only this derived hint in the linker view.
        let mut stop = true;
        for next in &handlers[i + 1..] {
            let next_start = usize::from(u16::from_be_bytes([next[0], next[1]]));
            let next_length = usize::from(u16::from_be_bytes([next[2], next[3]]) & 0x7fff);
            let next_end = next_start + next_length;
            if start < next_end && next_start < start + length {
                stop = false;
                // A contradictory hint is correctable for equal or enclosing
                // ranges, where the specification explicitly defines zero.
                if c & 0x80 != 0 && (next_start > start || next_end < start + length) {
                    return Err(Error::Encoding);
                }
            }
        }
        if (c & 0x80 != 0) != stop {
            canonical.to_mut()[i][2] = (c & 0x7f) | (u8::from(stop) << 7);
        }
        previous = target;
    }
    Ok(canonical)
}

struct MethodComponent<'a> {
    body: &'a [u8],
    handlers: &'a [[u8; 8]],
}

impl MethodComponent<'_> {
    fn described_handlers(
        &self,
        start: usize,
        end: usize,
        descriptor: &[u8; 12],
    ) -> Result<&[[u8; 8]]> {
        let range = self.handler_range(start, end)?;
        let count = usize::from(u16::from_be_bytes([descriptor[8], descriptor[9]]));
        let first = usize::from(u16::from_be_bytes([descriptor[10], descriptor[11]]));
        if count != range.len() || first != if range.is_empty() { 0 } else { range.start } {
            return Err(Error::Encoding);
        }
        Ok(&self.handlers[range])
    }

    // Handlers are sorted by target. Use the entire method to find its entries,
    // then exclude the header when validating the protected and handler code.
    fn handler_range(&self, start: usize, end: usize) -> Result<core::ops::Range<usize>> {
        let header = if self.body.get(start).ok_or(Error::Encoding)? & 0x80 != 0 {
            4
        } else {
            2
        };
        let code = start + header;
        if code > end || end > self.body.len() {
            return Err(Error::Encoding);
        }
        let target = |entry: &[u8; 8]| usize::from(u16::from_be_bytes([entry[4], entry[5]]));
        let first = self.handlers.partition_point(|entry| target(entry) < start);
        let last = self.handlers.partition_point(|entry| target(entry) < end);
        for entry in &self.handlers[first..last] {
            let begin = usize::from(u16::from_be_bytes([entry[0], entry[1]]));
            let length = usize::from(u16::from_be_bytes([entry[2], entry[3]]) & 0x7fff);
            if begin < code || begin + length > end || target(entry) < code {
                return Err(Error::Encoding);
            }
        }
        Ok(first..last)
    }
}

// Each table is a delta-coded stream of operand positions relative to
// the Method component body. A delta of 255 always has a continuation.
#[derive(Clone, Copy)]
struct Locations<'a> {
    deltas: &'a [u8],
    previous: usize,
}

impl<'a> Locations<'a> {
    fn read(input: &mut &'a [u8]) -> Result<Self> {
        let n = word(input)?;
        Ok(Self {
            deltas: bytes(input, n)?,
            previous: 0,
        })
    }

    fn next_position(&mut self) -> Result<usize> {
        loop {
            let delta = bytes(&mut self.deltas, 1)?[0];
            self.previous += usize::from(delta);
            if delta != 255 {
                return Ok(self.previous);
            }
        }
    }
    /// Another applet view links this complete method and checks every operand.
    fn skip_method(&mut self, start: usize, end: usize) -> Result<()> {
        while !self.deltas.is_empty() {
            let mut next = *self;
            let offset = next.next_position()?;
            if offset >= end {
                break;
            }
            if offset < start {
                return Err(Error::Encoding);
            }
            *self = next;
        }
        Ok(())
    }

    fn consume(&mut self, expected: usize) -> Result<()> {
        if self.next_position()? != expected {
            return Err(Error::Encoding);
        }
        Ok(())
    }
}

// VM spec 6.9.1: a reference occupies five nibbles including its class_ref.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DescriptorType {
    Primitive(u8),
    Reference { array: bool, class: u16 },
}

impl DescriptorType {
    fn in_import_range(self, count: u8) -> bool {
        match self {
            Self::Reference { class, .. } if class >= 0x8000 => {
                (class.to_be_bytes()[0] & 0x7f) < count
            }
            _ => true,
        }
    }
}

fn read_signature(input: &mut &[u8]) -> Result<Vec<DescriptorType>> {
    let count = usize::from(bytes(input, 1)?[0]);
    let encoded = bytes(input, count.div_ceil(2))?;
    if count == 0 || (count % 2 == 1 && encoded[count / 2] & 15 != 0) {
        return Err(Error::Encoding);
    }
    let mut nibbles = encoded.iter().flat_map(|b| [b >> 4, b & 15]).take(count);
    let mut types = Vec::new();
    while let Some(tag) = nibbles.next() {
        types.push(match tag {
            1 if nibbles.clone().next().is_none() => DescriptorType::Primitive(1),
            2..=5 | 0xa..=0xd => DescriptorType::Primitive(tag),
            6 | 0xe => {
                let mut class = 0;
                for _ in 0..4 {
                    class = (class << 4) | u16::from(nibbles.next().ok_or(Error::Encoding)?);
                }
                if class >= 0x8000 && class as u8 == 0xff {
                    return Err(Error::Encoding);
                }
                DescriptorType::Reference {
                    array: tag == 0xe,
                    class,
                }
            }
            _ => return Err(Error::Encoding),
        });
    }
    Ok(types)
}

// Object declares equals at token 0. A compact 2.3 subclass can remap it.
// Keep boolean distinct from byte and short while the CAP type information exists.
fn is_equals_signature(types: &[DescriptorType], imports: Imports) -> bool {
    matches!(
        types,
        [DescriptorType::Reference { array: false, class }, DescriptorType::Primitive(2)]
            if imports.java_lang.is_some_and(|p| *class == u16::from_be_bytes([p, 0]))
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FieldType {
    /// Snapshot tag for a Shareable reference to the registered applet object.
    SharedApplet,
    GpRegistryEntry,
    GpSecureChannel,
    Interface(u16),
    Helper(u16),
    This,
    Applet,
    Object,
    Boolean,
    Byte,
    Short,
    Int,
    IntLow, // Second instance cell has no CAP field token.
    BooleanArray,
    ByteArray,
    ShortArray,
    IntArray,
    ObjectArray,
    /// Class or interface component, encoded as a class_ref in this CAP.
    TypedArray(u16),
    Aid,
    Resources,
    Digest,
    Checksum,
    RandomData,
    OneShot(OneShotKind),
    Pin,
    OwnerPin,
    ExtendedPin,
    PredecrementPin,
}

impl FieldType {
    pub(super) fn engine_type(self) -> Option<MethodType> {
        match self {
            Self::Checksum => Some(MethodType::Checksum),
            Self::Digest => Some(MethodType::Digest),
            Self::RandomData => Some(MethodType::RandomData),
            _ => None,
        }
    }
    pub(super) fn allows_object_index(self) -> bool {
        matches!(self, Self::Aid | Self::Pin | Self::OwnerPin) || self.engine_type().is_some()
    }
    pub(super) fn reference(self) -> bool {
        self.array_kind().is_some()
            || matches!(
                self,
                Self::Object
                    | Self::SharedApplet
                    | Self::GpRegistryEntry
                    | Self::GpSecureChannel
                    | Self::Helper(_)
                    | Self::Interface(_)
                    | Self::This
                    | Self::Applet
                    | Self::Aid
                    | Self::OneShot(_)
                    | Self::Resources
            )
            || self.is_engine()
            || self.is_pin()
    }

    pub(super) fn is_pin(self) -> bool {
        matches!(
            self,
            Self::Pin | Self::OwnerPin | Self::ExtendedPin | Self::PredecrementPin
        )
    }

    pub(super) fn is_engine(self) -> bool {
        matches!(self, Self::Digest | Self::Checksum | Self::RandomData)
    }

    pub(super) fn array_kind(self) -> Option<super::jcvm::ArrayKind> {
        use super::jcvm::ArrayKind;
        match self {
            Self::BooleanArray => Some(ArrayKind::Boolean),
            Self::ByteArray => Some(ArrayKind::Byte),
            Self::ShortArray => Some(ArrayKind::Short),
            Self::IntArray => Some(ArrayKind::Int),
            Self::ObjectArray | Self::TypedArray(_) => Some(ArrayKind::Reference),
            _ => None,
        }
    }

    pub(super) fn ordinary_object(self) -> bool {
        matches!(self, Self::Object | Self::Helper(_) | Self::Interface(_))
    }

    pub(super) fn byte(self) -> bool {
        matches!(self, Self::Boolean | Self::Byte)
    }

    pub(super) fn static_width(self) -> usize {
        match self {
            Self::Int => 4,
            _ if self.byte() => 1,
            _ => 2,
        }
    }

    fn descriptor(self, imports: Imports, class_offset: u16) -> Result<DescriptorType> {
        Ok(match self {
            Self::SharedApplet | Self::GpRegistryEntry | Self::GpSecureChannel | Self::IntLow => {
                return Err(Error::Encoding)
            } // Runtime reference tag only.
            Self::Boolean => DescriptorType::Primitive(2),
            Self::Byte => DescriptorType::Primitive(3),
            Self::Short => DescriptorType::Primitive(4),
            Self::Int => DescriptorType::Primitive(5),
            Self::BooleanArray => DescriptorType::Primitive(0xa),
            Self::ShortArray => DescriptorType::Primitive(0xc),
            Self::IntArray => DescriptorType::Primitive(0xd),
            Self::ByteArray => DescriptorType::Primitive(0xb),
            Self::Helper(class) | Self::Interface(class) => DescriptorType::Reference {
                array: false,
                class,
            },
            Self::This => DescriptorType::Reference {
                array: false,
                class: class_offset,
            },
            Self::TypedArray(class) => DescriptorType::Reference { array: true, class },
            Self::Applet => DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([imports.framework, 3]),
            },
            Self::Object | Self::ObjectArray => DescriptorType::Reference {
                array: self == Self::ObjectArray,
                class: u16::from_be_bytes([imports.java_lang.ok_or(Error::Encoding)?, 0]),
            },
            Self::Aid => DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([imports.framework, 6]),
            },
            Self::Resources => DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([imports.framework, 23]),
            },
            Self::Pin | Self::OwnerPin | Self::ExtendedPin | Self::PredecrementPin => {
                DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([
                        imports.framework,
                        match self {
                            Self::Pin => 1,
                            Self::ExtendedPin => 19,
                            Self::PredecrementPin => 20,
                            _ => 9,
                        },
                    ]),
                }
            }
            Self::RandomData | Self::OneShot(_) => DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([
                    imports.security.ok_or(Error::Encoding)?,
                    if let Self::OneShot(kind) = self {
                        kind.class()
                    } else {
                        14
                    },
                ]),
            },
            Self::Digest | Self::Checksum => DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([
                    imports.security.ok_or(Error::Encoding)?,
                    if self == Self::Digest { 11 } else { 21 },
                ]),
            },
        })
    }
}

// Field descriptors encode primitive types inline and reference types as
// byte offsets into the same type table used for signatures (VM §6.14.3).
fn instance_field_type(
    encoded: u16,
    types: &[(usize, Vec<DescriptorType>)],
    imports: Imports,
    class_offset: u16,
) -> Result<FieldType> {
    match encoded {
        0x8002 => Ok(FieldType::Boolean),
        0x8003 => Ok(FieldType::Byte),
        0x8004 => Ok(FieldType::Short),
        0x8005 if imports.scalar_int => Ok(FieldType::Int),
        0x8005 => Err(Error::Unsupported),
        0x8000.. => Err(Error::Encoding),
        offset => {
            let index = types
                .binary_search_by_key(&usize::from(offset), |t| t.0)
                .map_err(|_| Error::Encoding)?;
            match types[index].1.as_slice() {
                [DescriptorType::Primitive(0xa)] => Ok(FieldType::BooleanArray),
                [DescriptorType::Primitive(0xb)] => Ok(FieldType::ByteArray),
                [DescriptorType::Primitive(0xd)] if imports.scalar_int => Ok(FieldType::IntArray),
                [DescriptorType::Primitive(0xc)] => Ok(FieldType::ShortArray),
                [DescriptorType::Reference { array: true, class }] => Ok(
                    if imports.reference_type(*class, class_offset)? == MethodType::Object {
                        FieldType::ObjectArray
                    } else {
                        FieldType::TypedArray(*class)
                    },
                ),
                [DescriptorType::Reference {
                    array: false,
                    class,
                }] => match imports.reference_type(*class, class_offset)? {
                    MethodType::Interface(id) => Ok(FieldType::Interface(id)),
                    MethodType::Helper(class) => Ok(FieldType::Helper(class)),
                    MethodType::ToolkitException
                    | MethodType::AdminException
                    | MethodType::DateTimeException
                    | MethodType::Throwable
                    | MethodType::Exception
                    | MethodType::RuntimeException
                    | MethodType::ArrayIndexOutOfBoundsException
                    | MethodType::IndexOutOfBoundsException
                    | MethodType::NegativeArraySizeException
                    | MethodType::NullPointerException
                    | MethodType::ClassCastException
                    | MethodType::ArithmeticException
                    | MethodType::SecurityException
                    | MethodType::ArrayStoreException
                    | MethodType::CardException
                    | MethodType::CardRuntimeException
                    | MethodType::ServiceException
                    | MethodType::UiccException
                    | MethodType::IoException
                    | MethodType::RemoteException
                    | MethodType::SuciException
                    | MethodType::GeoException
                    | MethodType::SimViewException => Ok(FieldType::Helper(*class)),
                    MethodType::This => Ok(FieldType::This),
                    MethodType::Object => Ok(FieldType::Object),
                    MethodType::Applet => Ok(FieldType::Applet),
                    MethodType::Aid => Ok(FieldType::Aid),
                    MethodType::Resources => Ok(FieldType::Resources),
                    MethodType::Digest => Ok(FieldType::Digest),
                    MethodType::Checksum => Ok(FieldType::Checksum),
                    MethodType::OneShot(kind) => Ok(FieldType::OneShot(kind)),
                    MethodType::RandomData => Ok(FieldType::RandomData),
                    MethodType::OwnerPin => Ok(FieldType::OwnerPin),
                    MethodType::Pin => Ok(FieldType::Pin),
                    MethodType::ExtendedPin => Ok(FieldType::ExtendedPin),
                    MethodType::PredecrementPin => Ok(FieldType::PredecrementPin),
                    _ => Err(Error::Unsupported),
                },
                [DescriptorType::Primitive(0xd)] => Err(Error::Unsupported),
                _ => Err(Error::Encoding),
            }
        }
    }
}

fn instance_field_types(
    field_descriptors: &[[u8; 7]],
    owner: u16,
    class_offset: u16,
    types: &[(usize, Vec<DescriptorType>)],
    imports: Imports,
) -> Result<Vec<FieldType>> {
    let instance_count = field_descriptors
        .iter()
        .filter(|f| f[1] & 8 == 0)
        .map(|f| if f[5..7] == [0x80, 5] { 2 } else { 1 })
        .sum();
    let mut slots = alloc::vec![None; instance_count];
    for &[token, flags, hi, lo, slot, type_hi, ty] in field_descriptors {
        if flags & 8 != 0 {
            continue;
        }
        if flags & !0x17 != 0
            || !matches!(flags & 7, 0 | 1 | 2 | 4)
            || u16::from_be_bytes([hi, lo]) != owner
            || token != slot
        {
            return Err(Error::Encoding);
        }
        let ty = instance_field_type(
            u16::from_be_bytes([type_hi, ty]),
            types,
            imports,
            class_offset,
        )?;
        // VM §4.3.7.5 assigns public/protected tokens first, then
        // package/private tokens; all references form one contiguous region.
        let public = flags & 5 != 0;
        let rank = match (public, ty.reference()) {
            (true, false) => 0,
            (true, true) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        if ty == FieldType::Int
            && slots
                .get_mut(usize::from(slot) + 1)
                .ok_or(Error::Encoding)?
                .replace((rank, FieldType::IntLow))
                .is_some()
        {
            return Err(Error::Encoding);
        }
        let prior = slots.get_mut(usize::from(slot)).ok_or(Error::Encoding)?;
        if prior.replace((rank, ty)).is_some() {
            return Err(Error::Encoding);
        }
    }
    let mut previous_rank = 0;
    slots
        .into_iter()
        .map(|slot| {
            let (rank, ty) = slot.ok_or(Error::Encoding)?;
            if rank < previous_rank {
                return Err(Error::Encoding);
            }
            previous_rank = rank;
            Ok(ty)
        })
        .collect()
}

#[derive(Clone, Copy, Default)]
struct InterfaceImports<'a> {
    security: Option<u8>,
    crypto: Option<u8>,
    reason_exception_classes: [Option<u16>; 10],
    tlv: Option<u8>,
    io_exception_class: Option<u16>,
    usim_access: Option<u8>,
    gp_personalization: Option<u8>,
    rmi: Option<u8>,
    apdu: Option<u8>,
    toolkit_interface: Option<u16>,
    applet_events: bool,
    framework_service: Option<u8>,
    shareables: &'a [ImportedInterface],
    geo_listener: Option<u8>,
    suci_calculator: Option<u8>,
    library_classes: Option<&'a BTreeMap<u16, Shared<crate::jcvm::LibraryClass>>>,
    imported_parents: Option<&'a BTreeMap<u16, Vec<u16>>>,
}

// Number of inherited public virtual slots (including Object.equals) in the 3.0.5 EXP.
pub(super) fn engine_slots(security: Option<u8>, crypto: Option<u8>, class: u16) -> Option<u8> {
    let [p, t] = class.to_be_bytes();
    if Some(p) == security {
        match t {
            11 => Some(6),
            14 | 21 => Some(5),
            15 => Some(14),
            22 => Some(4),
            26 => Some(7),
            _ => None,
        }
    } else if Some(p) == crypto {
        match t {
            1 => Some(8),
            3 => Some(12),
            _ => None,
        }
    } else {
        None
    }
}

/// An imported interface in the consuming CAP's class reference namespace.
#[derive(Clone)]
pub(super) struct ImportedInterface {
    pub id: u16,
    /// None when a method signature cannot cross an applet context.
    methods: Option<Vec<Vec<DescriptorType>>>,
}

impl ImportedInterface {
    pub fn find(imports: &[Self], id: u16) -> Option<&Self> {
        imports
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
            .map(|i| &imports[i])
    }
}

#[derive(Default)]
struct Interfaces {
    declared: BTreeMap<u16, Vec<u8>>,
    references: Vec<[u8; 2]>,
    shareable: bool,
    // Public virtual method tokens, in the order declared by MultiSelectable.
    multi: Option<[u8; 2]>,
    uninstall: Option<u8>,
    // GP export tokens 0 (Application) and 8 (Personalization).
    process_data: [Option<u8>; 2],
    process_toolkit: Option<u8>,
    extended: bool,
}

impl Interfaces {
    fn read(
        classes: &mut &[u8],
        count: u8,
        framework: u8,
        extensions: InterfaceImports<'_>,
    ) -> Result<Self> {
        let mut set = Self::default();
        for _ in 0..count {
            let reference: [u8; 2] = fixed(classes)?;
            let size = usize::from(bytes(classes, 1)?[0]);
            let slots = bytes(classes, size)?;
            if set.references.contains(&reference) {
                return Err(Error::Encoding);
            }
            match reference {
                [p, kind @ (0 | 8)] if Some(p) == extensions.gp_personalization => {
                    let [slot @ 0..=127] = slots else {
                        return Err(Error::Encoding);
                    };
                    set.process_data[usize::from(kind == 8)] = Some(*slot);
                    set.shareable = true;
                    set.declared
                        .insert(u16::from_be_bytes(reference), slots.to_vec());
                }
                [hi, lo]
                    if hi < 0x80
                        || (Some(hi) == extensions.usim_access && lo <= 1 && slots.is_empty())
                        || (Some(hi) == extensions.rmi && lo == 0 && slots.is_empty())
                        || (Some(hi) == extensions.framework_service && lo <= 2)
                        || (Some(hi) == extensions.geo_listener && lo == 1)
                        || (Some(hi) == extensions.suci_calculator && lo == 0)
                        || ImportedInterface::find(
                            extensions.shareables,
                            u16::from_be_bytes(reference),
                        )
                        .is_some() =>
                {
                    set.declared
                        .insert(u16::from_be_bytes([hi, lo]), slots.to_vec());
                }
                [p, 2] if p == framework && slots.is_empty() => set.shareable = true,
                [p, 17] if p == framework => {
                    let [select, deselect] = *slots else {
                        return Err(Error::Encoding);
                    };
                    if select == deselect || select >= 128 || deselect >= 128 {
                        return Err(Error::Encoding);
                    }
                    set.multi = Some([select, deselect]);
                }
                [p, 18] if p == framework && extensions.applet_events => {
                    let [slot @ 0..=127] = slots else {
                        return Err(Error::Encoding);
                    };
                    set.uninstall = Some(*slot);
                }
                _ if Some(u16::from_be_bytes(reference)) == extensions.toolkit_interface => {
                    let [slot @ 0..=127] = slots else {
                        return Err(Error::Encoding);
                    };
                    set.process_toolkit = Some(*slot);
                    set.shareable = true;
                }
                [p, 0] if Some(p) == extensions.apdu && slots.is_empty() => set.extended = true,
                _ => return Err(Error::Unsupported),
            }
            set.references.push(reference);
        }
        Ok(set)
    }
}

struct ClassInfo {
    remote: Option<remote::Class>,
    declared_parent: u16,
    extends_card_exception: bool,
    extends_owner_pin: bool,
    extends_basic_service: bool,
    extends_rmi_service: bool,
    extends_applet: bool,
    parent: Option<u16>,
    public_slots: u8,
    cap22_slots: u8,
    equals_slot: Option<u8>,
    applet_slots: [Option<u8>; 8],
    token_map: crate::jcvm::VirtualTokens,
    // End of the tables physically present in this class (§6.9.2.3).
    // A table containing only overrides can end below the inherited slot count.
    table_ends: [u8; 2],
    implemented_interfaces: Vec<[u8; 2]>,
    offset: u16,
    field_count: u8,
    total_field_cells: usize,
    first_ref: usize,
    ref_count: usize,
    interfaces: Interfaces,
    virtuals: Vec<(u8, usize)>,
}
impl ClassInfo {
    fn applet_callback(&self, slot: u8) -> Option<u8> {
        self.applet_slots
            .iter()
            .position(|&v| v == Some(slot))
            .map(|i| i as u8)
    }

    fn applet_slot(&self, callback: u8) -> Option<u8> {
        self.applet_slots[usize::from(callback)]
    }

    fn read(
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

fn read_token_mapping(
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

struct Classes {
    remote_names: BTreeMap<u16, Vec<u8>>,
    remote_signatures: BTreeMap<u16, Vec<DescriptorType>>,

    applet: ClassInfo,
    applet_ancestors: Vec<u16>,
    helpers: BTreeMap<u16, ClassInfo>,
    interface_ids: Vec<u16>,
    parents: BTreeMap<u16, Vec<u16>>,
}

// Read only the install method's declaring class from the Descriptor. The full
// pass checks signatures, access, class tokens and exact method boundaries.
fn install_owners(mut descriptor: &[u8], modules: &[(&[u8], usize)]) -> Result<Vec<u16>> {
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

fn read_interface(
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

struct ClassComponent {
    remote_names: BTreeMap<u16, Vec<u8>>,
    remote_signatures: BTreeMap<u16, Vec<DescriptorType>>,
    classes: BTreeMap<u16, ClassInfo>,
    interface_ids: Vec<u16>,
    parents: BTreeMap<u16, Vec<u16>>,
}

fn read_class_component(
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
fn select_applet(component: ClassComponent, owners: &[u16], selected: usize) -> Result<Classes> {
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
/// Compact CAP static image, VM §6.11. Initialized arrays head the reference segment.
struct StaticImage<'a> {
    references: usize,
    arrays: Vec<(FieldType, &'a [u8])>,
    defaults: usize,
    initialized: &'a [u8],
}

impl<'a> StaticImage<'a> {
    fn read(
        mut component: &'a [u8],
        declared_size: usize,
        array_count: usize,
        array_bytes: usize,
    ) -> Result<Self> {
        if word(&mut component)? != declared_size {
            return Err(Error::Encoding);
        }
        let references = word(&mut component)?;
        if word(&mut component)? != array_count || array_count > references {
            return Err(Error::Encoding);
        }
        if array_count > crate::jcvm::MAX_ARRAYS {
            return Err(Error::Limit);
        }
        let mut arrays = Vec::new();
        let mut total = 0;
        for _ in 0..array_count {
            let ty = match bytes(&mut component, 1)?[0] {
                2 => FieldType::BooleanArray,
                3 => FieldType::ByteArray,
                4 => FieldType::ShortArray,
                5 => FieldType::IntArray,
                _ => return Err(Error::Encoding),
            };
            let len = word(&mut component)?;
            let width = ty.array_kind().ok_or(Error::Encoding)?.width();
            let data = bytes(&mut component, len)?;
            if len % width != 0
                || len / width > i16::MAX as usize
                || (ty == FieldType::BooleanArray && data.iter().any(|&v| v > 1))
            {
                return Err(Error::Encoding);
            }
            total += len;
            arrays.push((ty, data));
        }
        if total != array_bytes {
            return Err(Error::Encoding);
        }
        let defaults = word(&mut component)?;
        let n = word(&mut component)?;
        if component.len() != n || references * 2 + defaults + n != declared_size {
            return Err(Error::Encoding);
        }
        Ok(Self {
            references,
            arrays,
            defaults,
            initialized: component,
        })
    }

    fn values(&self, fields: &[(usize, FieldType)]) -> Result<Vec<i16>> {
        let mut end = 0;
        let mut values = Vec::with_capacity(fields.len());
        let mut low_words = Vec::new();
        let reference_end = self.references * 2;
        let zero_end = reference_end + self.defaults;
        for &(offset, ty) in fields {
            if offset != end || ty.reference() != (offset < reference_end) {
                return Err(Error::Encoding);
            }
            end += ty.static_width();
            let index = values.len();
            let value = if let Some((kind, _)) = self.arrays.get(index) {
                if ty != *kind {
                    return Err(Error::Encoding);
                }
                (index + 1) as i16
            } else if end <= zero_end {
                if ty == FieldType::Int {
                    low_words.push(0);
                }
                0
            } else {
                let start = offset.checked_sub(zero_end).ok_or(Error::Encoding)?;
                let data = self
                    .initialized
                    .get(start..end - zero_end)
                    .ok_or(Error::Encoding)?;
                match (ty, data) {
                    (FieldType::Int, [a, b, c, d]) => {
                        low_words.push(i16::from_be_bytes([*c, *d]));
                        i16::from_be_bytes([*a, *b])
                    }
                    (FieldType::Short, [hi, lo]) => i16::from_be_bytes([*hi, *lo]),
                    (FieldType::Byte, [v]) => i16::from(*v as i8),
                    (FieldType::Boolean, [v @ 0..=1]) => i16::from(*v),
                    _ => return Err(Error::Encoding),
                }
            };
            values.push(value);
        }
        if end != zero_end + self.initialized.len() {
            return Err(Error::Encoding);
        }
        values.extend(low_words);
        Ok(values)
    }
}

// RefLocation identifies each typed field access. With no Descriptor, the
// second cell of an int is still reserved even if another CP entry refers to it.
fn stripped_instance_fields(
    class_offset: u16,
    layout: (u8, core::ops::Range<usize>),
    scalar_int: bool,
    pool: &[[u8; 4]],
    methods: &[u8],
    narrow: Locations<'_>,
    wide: Locations<'_>,
) -> Result<Option<Vec<FieldType>>> {
    let (count, references) = layout;
    let (fields, typed) = stripped_layout(
        class_offset,
        (count, references),
        scalar_int,
        pool,
        methods,
        narrow,
        wide,
    )?;
    Ok(typed.then_some(fields))
}

fn stripped_layout(
    class_offset: u16,
    layout: (u8, core::ops::Range<usize>),
    scalar_int: bool,
    pool: &[[u8; 4]],
    methods: &[u8],
    narrow: Locations<'_>,
    wide: Locations<'_>,
) -> Result<(Vec<FieldType>, bool)> {
    let (count, references) = layout;
    // Class gives the reference token range even without a Descriptor. Its
    // individual types are erased. The verifier requires an explicit cast
    // before an erased value can be used as a particular class or array.
    let mut slots: Vec<_> = (0..usize::from(count))
        .map(|index| references.contains(&index).then_some(FieldType::Object))
        .collect();
    let mut has_int = false;
    for (is_wide, mut locations) in [(false, narrow), (true, wide)] {
        while !locations.deltas.is_empty() {
            let position = locations.next_position()?;
            let mut operand = methods.get(position..).ok_or(Error::Encoding)?;
            let cp = if is_wide {
                word(&mut operand)?
            } else {
                usize::from(bytes(&mut operand, 1)?[0])
            };
            let [2, high, low, slot] = *pool.get(cp).ok_or(Error::Encoding)? else {
                continue;
            };
            let opcode = methods
                .get(..position)
                .and_then(|s| s.last())
                .ok_or(Error::Encoding)?;
            let ty = match opcode {
                // References in an imported class use the provider's field schema.
                0x83 | 0x87 | 0xa9 | 0xad | 0xb1 | 0xb5 if high >= 0x80 => continue,
                0x83 | 0x87 | 0xa9 | 0xad | 0xb1 | 0xb5 => FieldType::Object,
                0x86 | 0x8a | 0xac | 0xb0 | 0xb4 | 0xb8 => FieldType::Int,
                0x84 | 0x88 | 0xaa | 0xae | 0xb2 | 0xb6 => FieldType::Byte,
                0x85 | 0x89 | 0xab | 0xaf | 0xb3 | 0xb7 => FieldType::Short,
                _ => return Err(Error::Unsupported),
            };
            if ty == FieldType::Int {
                if !scalar_int {
                    return Err(Error::Unsupported);
                }
                // The decoder requires a scalar layout even when the only
                // int field accessed is declared in an imported class.
                has_int = true;
            }
            if u16::from_be_bytes([high, low]) != class_offset {
                // Imported field tokens are resolved against their own class.
                continue;
            }
            if ty.reference() != references.contains(&usize::from(slot)) {
                return Err(Error::Encoding);
            }
            let mut set = |i, ty| {
                let field: &mut Option<FieldType> = slots.get_mut(i).ok_or(Error::Encoding)?;
                if field.replace(ty).is_some_and(|previous| previous != ty) {
                    return Err(Error::Encoding);
                }
                Ok(())
            };
            set(usize::from(slot), ty)?;
            if ty == FieldType::Int {
                set(usize::from(slot) + 1, FieldType::IntLow)?;
            }
        }
    }

    if pool.iter().any(|&[tag, hi, lo, token]| {
        tag == 2
            && u16::from_be_bytes([hi, lo]) == class_offset
            && slots.get(usize::from(token)) == Some(&Some(FieldType::IntLow))
    }) {
        return Err(Error::Encoding);
    }
    Ok((
        slots
            .into_iter()
            .map(|f| f.unwrap_or(FieldType::Short))
            .collect(),
        has_int || !references.is_empty(),
    ))
}

// A stripped load file has no declarations for its scalar static image. The
// two-byte CP operands listed in RefLocation identify exactly which bytes of
// Method to inspect. The normal instruction decoder subsequently checks every
// reported location and width against the actual instruction boundaries.
fn stripped_static_fields(
    image_size: usize,
    image: &StaticImage,
    pool: &[[u8; 4]],
    methods: &[u8],
    mut locations: Locations<'_>,
    allow_array_writes: bool,
) -> Result<Vec<(usize, FieldType)>> {
    if image_size == 0 && pool.iter().all(|entry| entry[0] != 5) {
        return Ok(Vec::new());
    }
    let mut widths = alloc::vec![None; image_size];
    for i in 0..image.references {
        let ty = image.arrays.get(i).map_or(FieldType::Object, |a| a.0);
        *widths.get_mut(2 * i).ok_or(Error::Encoding)? = Some(ty);
    }
    while !locations.deltas.is_empty() {
        let position = locations.next_position()?;
        let mut operand = methods.get(position..).ok_or(Error::Encoding)?;
        let entry = pool.get(word(&mut operand)?).ok_or(Error::Encoding)?;
        if let [5, 0, hi, lo] = *entry {
            let offset = usize::from(u16::from_be_bytes([hi, lo]));
            let opcode = methods.get(..position).and_then(|s| s.last());
            let ty = match opcode {
                Some(0x7c | 0x80) => FieldType::Byte,
                Some(0x7d | 0x81) => FieldType::Short,
                Some(op @ (0x7b | 0x7f))
                    if (*op == 0x7b || allow_array_writes)
                        && offset % 2 == 0
                        && offset / 2 < image.references =>
                {
                    widths[offset].ok_or(Error::Encoding)?
                }
                Some(0x7e | 0x82) => FieldType::Int,
                Some(0x7b | 0x7f) => return Err(Error::Unsupported),
                _ => return Err(Error::Encoding),
            };
            if widths
                .get_mut(offset)
                .ok_or(Error::Encoding)?
                .replace(ty)
                .is_some_and(|prior| prior != ty)
            {
                return Err(Error::Encoding);
            }
        }
    }
    let mut fields = Vec::new();
    let mut offset = 0;
    while offset < image_size {
        // Bytes with no typed access must retain their exact initial contents.
        let ty = widths[offset].unwrap_or(FieldType::Byte);
        fields.push((offset, ty));
        offset += ty.static_width();
    }
    if offset != image_size {
        return Err(Error::Encoding);
    }
    // Every CP reference, even an unused one, must address a field boundary.
    for &[tag, padding, hi, lo] in pool {
        // Imported references were resolved against the exporter, including
        // unused pool entries. They do not describe this package image.
        if tag == 5 && padding & 0x80 == 0 {
            let offset = usize::from(u16::from_be_bytes([hi, lo]));
            if padding != 0 || fields.binary_search_by_key(&offset, |f| f.0).is_err() {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(fields)
}

#[derive(Clone, Copy)]
enum StaticFieldOwner {
    Applet,
    Library,
}

fn described_static_fields(
    descriptors: &[[u8; 7]],
    types: &[(usize, Vec<DescriptorType>)],
    imports: Imports,
    class_offset: u16,
    owner: StaticFieldOwner,
) -> Result<Vec<(usize, FieldType)>> {
    let mut fields = Vec::new();
    let mut public_tokens = Vec::new();
    for &[token, flags, padding, hi, lo, th, tl] in descriptors {
        if flags & 8 == 0 {
            continue;
        }
        if padding != 0 || !matches!(flags & !0x10, 8 | 9 | 10 | 12) {
            return Err(Error::Encoding);
        }
        if flags & 5 != 0 {
            public_tokens.push(usize::from(token));
        } else if token != 0xff {
            return Err(Error::Encoding);
        }
        let ty = instance_field_type(u16::from_be_bytes([th, tl]), types, imports, class_offset)?;
        // A library may declare an uninitialized reference of any field type.
        // The applet image supports package arrays and native AID/resource roots.
        let supported = match owner {
            StaticFieldOwner::Library => ty.reference() || flags & 0x10 == 0,
            StaticFieldOwner::Applet => {
                ty.array_kind().is_some()
                    || (flags & 0x10 == 0
                        && (!ty.reference() || matches!(ty, FieldType::Aid | FieldType::Resources)))
            }
        };
        if !supported {
            return Err(Error::Unsupported);
        }
        fields.push((usize::from(u16::from_be_bytes([hi, lo])), ty));
    }
    public_tokens.sort_unstable();
    if public_tokens.iter().copied().ne(0..public_tokens.len()) {
        return Err(Error::Encoding);
    }
    fields.sort_unstable_by_key(|field| field.0);
    Ok(fields)
}

// CardException and CardRuntimeException export the same reason accessors.
fn reason_accessor_signature(token: u8) -> Result<&'static [DescriptorType]> {
    use DescriptorType::Primitive as P;
    match token {
        1 => Ok(&[P(4)]),
        2 => Ok(&[P(4), P(1)]),
        _ => Err(Error::Encoding),
    }
}

fn service_signature(framework: u8, token: u8) -> Result<Vec<DescriptorType>> {
    use DescriptorType::Primitive as P;
    let apdu = DescriptorType::Reference {
        array: false,
        class: u16::from_be_bytes([framework, 10]),
    };
    Ok(match token {
        1..=3 | 6 | 12 => alloc::vec![apdu, P(2)],
        4 | 8 | 10 => alloc::vec![apdu, P(4)],
        5 => alloc::vec![apdu, P(1)],
        7 | 9 => alloc::vec![apdu, P(4), P(1)],
        11 | 13 => alloc::vec![apdu, P(4), P(2)],
        14..=17 => alloc::vec![apdu, P(3)],
        18 => alloc::vec![P(2)],
        19 => alloc::vec![P(3), P(1)],
        _ => return Err(Error::Encoding),
    })
}

type ImportedPackages<'a> = BTreeMap<u8, (Shared<[u8]>, &'a InterfaceTable)>;

/// Relocated ancestry for heap types that a library can produce without a
/// matching class reference in the client's Import component.
#[derive(Default)]
pub(super) struct RuntimeParents {
    pub(super) interfaces: BTreeMap<u16, Vec<u16>>,
    pub(super) classes: BTreeMap<u16, u16>,
    /// Object layouts and method tables that only library code can address.
    pub(super) runtime_classes: BTreeMap<u16, Shared<crate::jcvm::LibraryClass>>,
}

impl RuntimeParents {
    fn from_packages(
        packages: &BTreeMap<&[u8], (u8, &InterfaceTable)>,
        target: &InterfaceTable,
    ) -> Self {
        let definitions: BTreeMap<_, _> = packages
            .iter()
            .flat_map(|(&aid, &(slot, exports))| {
                exports.exported.iter().map(move |(&token, &offset)| {
                    ((aid, offset), u16::from_be_bytes([slot, token]))
                })
            })
            .collect();
        let mut parents = Self::default();
        for (&aid, &(slot, exports)) in packages {
            for (&token, &offset) in &exports.exported {
                let ancestors = exports.parents[&offset]
                    .iter()
                    .filter_map(|parent| {
                        if *parent == exports.shareable {
                            return (target.shareable != u16::MAX).then_some(target.shareable);
                        }
                        if Some(*parent) == exports.remote_marker {
                            return target.remote_marker;
                        }
                        let definition = exports
                            .imported
                            .get(parent)
                            .map_or((aid, *parent), |(other, offset)| (other.as_ref(), *offset));
                        definitions.get(&definition).copied()
                    })
                    .collect();
                parents
                    .interfaces
                    .insert(u16::from_be_bytes([slot, token]), ancestors);
            }
            if let Some(lang) = target.java_lang {
                for (&token, class) in exports.class_exports.iter().chain(&exports.hidden_classes) {
                    let parent = class.library_parent;
                    let lang_parent = class.lang_parent;
                    let id = u16::from_be_bytes([slot, token]);
                    if let Some(parent) = parent {
                        if let Some(&token) = exports.library_class_tokens.get(&parent) {
                            parents
                                .classes
                                .insert(id, u16::from_be_bytes([slot, token]));
                            continue;
                        }
                        let [foreign, token] = parent.to_be_bytes();
                        if let Some((local, _)) = exports
                            .library_type_imports
                            .get(&foreign)
                            .and_then(|aid| packages.get(aid.as_ref()))
                        {
                            parents
                                .classes
                                .insert(id, u16::from_be_bytes([*local, token]));
                        }
                    } else if lang_parent != 0 && !target.class_imports.contains_key(&id) {
                        parents
                            .classes
                            .insert(id, u16::from_be_bytes([lang, lang_parent]));
                    }
                }
            }
        }
        parents
    }
}

fn package_exports<'a>(
    installed: &'a [LoadPackage],
    aid: &[u8],
    major: u8,
    minor: u8,
) -> Result<&'a InterfaceTable> {
    installed
        .iter()
        .find(|p| p.aid == aid && p.version[0] == major && p.version[1] >= minor)
        .map(LoadPackage::exports)
        .filter(|table| {
            !table.exported.is_empty()
                || !table.static_exports.is_empty()
                || !table.field_exports.is_empty()
                || !table.class_exports.is_empty()
                || !table.type_only_exports.is_empty()
        })
        .ok_or(Error::RequiredLibrary)
}

#[derive(Clone, Copy, Default)]
struct ImportContext<'a> {
    type_only_classes: bool,
    /// Installed type providers outside an applet's wire import namespace.
    indirect: Option<(u8, &'a [LoadPackage])>,
    bindings: Option<&'a crate::jcvm::LibraryClassRefs>,
    scalar_int: bool,
    /// Pure interfaces can declare array parameters without crossing applet contexts.
    declarations_only: bool,
}

impl InterfaceTable {
    /// Translate offsets in this CAP and its Import component to a consumer's class references.
    fn bind_types(
        &self,
        package: u8,
        consumer: &Self,
        package_slot: impl Fn(&[u8]) -> Option<u8>,
    ) -> Shared<crate::jcvm::LibraryClassRefs> {
        let imports = self
            .library_type_imports
            .iter()
            .filter_map(|(&foreign, aid)| Some((foreign, package_slot(aid)?)))
            .chain(self.java_lang.zip(consumer.java_lang))
            .chain(self.framework.zip(consumer.framework))
            .chain(
                self.io_exception_class
                    .zip(consumer.io_exception_class)
                    .map(|(from, to)| (from.to_be_bytes()[0], to.to_be_bytes()[0])),
            )
            .collect();
        Shared::new(crate::jcvm::LibraryClassRefs {
            tokens: self.library_class_tokens.clone(),
            package,
            imports,
        })
    }

    // TS 31.130 Annex B exports two constant-only interfaces, tokens 0 and 1.
    fn import_usim_access(&mut self, package: Option<u8>, imports: &mut Vec<ImportedInterface>) {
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

    /// Java Card Classic service.exp 1.0. SecurityService and RemoteService
    /// inherit the three Service callbacks. They run in the applet's context.
    fn import_service_interfaces(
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

    fn import_packages(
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
                let binding =
                    provider.bind_types(package, self, |aid| type_packages.get(aid).map(|p| p.0));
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
            });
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
                exports.bind_types(package, self, |id| type_packages.get(id).map(|p| p.0));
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

    fn import_interfaces(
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
                // Reference loads and returns in a stripped provider do not
                // establish declared Java types at a package boundary.
                // Keep the exported interface identity for reference-only uses.
                if descriptors.is_none()
                    && (signature.result == Some(MethodType::Object)
                        || signature.arguments.contains(&MethodType::Object))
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

    fn link_parents(&mut self, parents: BTreeMap<u16, Vec<u16>>) -> Result<()> {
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
fn check_interface_exports(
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

fn read_interface_exports(exports: Option<&[u8]>) -> Result<BTreeMap<u8, u16>> {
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

/// Versions are expressed as major, minor in SAIP headers. CAP imports store
/// these two octets in the opposite order (JCVM §6.8).
#[derive(Clone, Copy)]
pub(super) enum Library {
    Framework,
    FrameworkService,
    Sensitive,
    Counter,
    Time,
    String,
    UiccAccess,
    UsimAccess,
    UiccAdmin,
    Toolkit,
    SimToolkit,
    SimAccess,
    GeoLocation,
    Suci,
    Usat,
    UiccSystem,
    ApduUtil,
    Apdu,
    GlobalPlatform,
    ArrayLogic,
    Intx,
    Tlv,
    Math,
    Security,
    Crypto,
    Lang,
    Io,
    Rmi,
}

impl Library {
    pub(super) fn resolve(aid: &[u8], major: u8, minor: u8) -> Result<Self> {
        Self::platform_package(aid, major, minor)?.ok_or(Error::RequiredLibrary)
    }

    fn platform_package(aid: &[u8], major: u8, minor: u8) -> Result<Option<Self>> {
        use Library::*;
        // 3GPP TS 43.019 Annex B, sim.toolkit export version 2.6.
        if aid
            == [
                0xa0, 0, 0, 0, 9, 0, 3, 255, 255, 255, 255, 0x89, 0x10, 0x71, 0, 2,
            ]
        {
            return (major == 2 && minor <= 6)
                .then_some(Some(SimToolkit))
                .ok_or(Error::RequiredLibrary);
        }
        if aid
            == [
                0xa0, 0, 0, 0, 9, 0, 3, 255, 255, 255, 255, 0x89, 0x10, 0x71, 0, 1,
            ]
        {
            return (major == 2 && minor <= 2)
                .then_some(Some(SimAccess))
                .ok_or(Error::RequiredLibrary);
        }
        if aid
            == [
                0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x30, 0, 0,
            ]
        {
            return ((major, minor) == (2, 0))
                .then_some(Some(GeoLocation))
                .ok_or(Error::RequiredLibrary);
        }
        let (library, max_minor) = match aid {
            [0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x40, 0, 0] => (Suci, 0),
            [0xa0, 0, 0, 0, 0x62, 1, 1] => (Framework, 8),
            [0xa0, 0, 0, 0, 0x62, 1, 1, 1] => (FrameworkService, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 7] => (Time, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 5, 3] => (Counter, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 5] => (Sensitive, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 4] => (String, 0),
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x11, 0, 0, 0] => (UiccAccess, 2),
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x11, 1, 0, 0] => (UiccAdmin, 0),
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x12, 0, 0, 0] => (Toolkit, 6),
            [0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x10, 0, 0] => {
                (UsimAccess, 3)
            }
            [0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x20, 0, 0] => {
                (Usat, 11)
            }
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x13, 0, 0, 0] => (UiccSystem, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 9, 1] => (ApduUtil, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 9] => (Apdu, 0),
            [0xa0, 0, 0, 1, 0x51, 0] => (GlobalPlatform, 6),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 1, 1] => (Intx, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 1] => (ArrayLogic, 1),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 3] => (Tlv, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 8, 2] => (Math, 0),
            [0xa0, 0, 0, 0, 0x62, 2, 1] => (Crypto, 7),
            [0xa0, 0, 0, 0, 0x62, 1, 2] => (Security, 7),
            [0xa0, 0, 0, 0, 0x62, 0, 1] => (Lang, 0),
            [0xa0, 0, 0, 0, 0x62, 0, 2] => (Io, 0),
            [0xa0, 0, 0, 0, 0x62, 0, 3] => (Rmi, 0),
            _ => return Ok(None),
        };
        (major == 1 && minor <= max_minor)
            .then_some(Some(library))
            .ok_or(Error::RequiredLibrary)
    }
}

pub(super) struct Package {
    pub scalar_int: bool,
    pub process_data: Option<crate::jcvm::PersonalizationMethod>,
    pub interfaces: Shared<InterfaceTable>,
    pub helper_fields: BTreeMap<u16, Vec<FieldType>>,
    pub resources: Shared<BTreeMap<u16, Shared<[u8]>>>,
    pub aid: Vec<u8>,
    pub version: [u8; 2],
    pub class: Vec<u8>,
    pub program: Program,
    pub selector: Option<Program>,
    pub deselector: Option<Program>,
    pub extended_length: bool,
    pub gp_api: bool,
    pub multi_callbacks: Option<[usize; 2]>,
    pub shareable_getter: Option<usize>,
    pub toolkit_getter: Option<usize>,
    pub storage_cells: u16,
    pub field_types: Option<Vec<FieldType>>,
    pub static_fields: Vec<(usize, FieldType)>,
    pub initial_statics: Vec<i16>,
    pub installer: Program,
    pub constructor: Option<Program>,
}

pub(super) enum PackageCode {
    Applets(Vec<Shared<Package>>),
    Library(alloc::boxed::Box<InterfaceTable>),
}

impl PackageCode {
    pub fn modules(&self) -> &[Shared<Package>] {
        match self {
            Self::Applets(modules) => modules,
            Self::Library(_) => &[],
        }
    }

    pub fn exports(&self) -> &InterfaceTable {
        match self {
            Self::Applets(modules) => &modules[0].interfaces,
            Self::Library(table) => table,
        }
    }

    pub fn link(block: &[u8], installed: &[LoadPackage]) -> Result<(Vec<u8>, [u8; 2], Self)> {
        log::debug!(
            "CAP link bytes={} installed_packages={}",
            block.len(),
            installed.len()
        );
        let components = parse_components(block)?;
        if components.standard[3].is_none() {
            return library::link(&components, installed);
        }
        let modules = Package::link_against(&components, installed)?;
        let first = modules.first().ok_or(Error::Encoding)?;
        Ok((
            first.aid.clone(),
            first.version,
            Self::Applets(modules.into_iter().map(Shared::new).collect()),
        ))
    }
}

impl Package {
    #[cfg(test)]
    fn link(block: &[u8]) -> Result<Self> {
        Self::link_modules(block)?.pop().ok_or(Error::Encoding)
    }

    #[cfg(test)]
    fn link_modules(block: &[u8]) -> Result<Vec<Self>> {
        Self::link_against(&parse_components(block)?, &[])
    }

    fn link_against(components: &Components<'_>, installed: &[LoadPackage]) -> Result<Vec<Self>> {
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
        let toolkit_interface = match (toolkit, sim_toolkit) {
            (Some(package), None) => Some(u16::from_be_bytes([package, 8])),
            (None, Some(package)) => Some(u16::from_be_bytes([package, 1])),
            (None, None) => None,
            (Some(_), Some(_)) => return Err(Error::Unsupported),
        };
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
            security.map(|p| u16::from_be_bytes([p, 12])),
            string.map(|p| u16::from_be_bytes([p, 0])),
            array_logic.map(|p| u16::from_be_bytes([p, 1])),
            tlv.map(|p| u16::from_be_bytes([p, 6])),
        ];
        let io_exception_class = java_io.map(|p| u16::from_be_bytes([p, 0]));
        let mut imports_table = InterfaceTable {
            framework: Some(framework),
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
        let uicc_constants = uicc_access.map(|p| u16::from_be_bytes([p, 1]));
        let toolkit_constants = toolkit.map(|p| u16::from_be_bytes([p, 7]));
        let usat_constants = usat.map(|p| u16::from_be_bytes([p, 0]));
        // javacard.framework.ISO7816 (export token 0) declares constants only.
        let iso7816 = u16::from_be_bytes([framework, 0]);
        for id in [
            Some(iso7816),
            uicc_constants,
            toolkit_constants,
            usat_constants,
        ]
        .into_iter()
        .flatten()
        {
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
        let mut targets = entries.iter().filter(|e| matches!(e, [6, 0, _, _]));
        let first = targets.next();
        let infer_methods = modules.len() > 1
            || class_component.classes.len() > 1
            || !class_component.interface_ids.is_empty()
            || class_component
                .classes
                .values()
                .any(|c| c.interfaces.process_toolkit.is_some())
            || targets.any(|e| Some(e) != first);
        let stripped = if components[11].is_none() && infer_methods {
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
        let constant_marker = |id: u16, slots: &[u8]| {
            let [package, token] = id.to_be_bytes();
            slots.is_empty()
                && (id == iso7816
                    || (Some(package) == usim_access && token <= 1)
                    || Some(id) == uicc_constants
                    || Some(id) == toolkit_constants
                    || (Some(id) == usat_constants && toolkit_constants.is_some()))
        };
        if (helper_classes.values().any(|info| {
            if info.extends_applet {
                !owners.contains(&info.offset) || info.parent.is_some()
            } else {
                Some(info.declared_parent) != java_lang.map(|p| u16::from_be_bytes([p, 0]))
                    || info.interfaces.references.iter().any(|reference| {
                        let id = u16::from_be_bytes(*reference);
                        info.interfaces
                            .declared
                            .get(&id)
                            .is_none_or(|slots| !constant_marker(id, slots))
                    })
                    || info.remote.is_some()
            }
        }) || (stripped.is_some() && !applet_ancestors.is_empty())
            || interfaces.declared.iter().any(|(&id, slots)| {
                let [package, token] = id.to_be_bytes();
                let personalization = Some(package) == globalplatform && matches!(token, 0 | 8);
                !interface_ids.contains(&id) && !constant_marker(id, slots) && !personalization
            }))
            && components[11].is_none()
        {
            return Err(Error::Unsupported);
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
        let method_offset = |token| virtuals.iter().find(|v| v.0 == token).map(|v| v.1);
        let callback_offset = |native| applet_class.applet_slot(native).and_then(method_offset);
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
        let (mut field_types, static_fields, member_access, mut helper_fields, mut interface_table) =
            if let Some(descriptor) = components[11] {
                let types = check_descriptors(
                    descriptor,
                    (&applet_class, &helper_classes),
                    &mut starts,
                    &method_component,
                    (entries, &imports_table, n),
                    imported,
                    modules,
                )?;
                // VM §4.3.7.5 makes reference tokens contiguous even when
                // externally visible and private fields are both present.
                let DescribedFields {
                    interfaces: mut table,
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
                    &mut table,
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
                (Some(types), statics, access, helper_fields, table)
            } else {
                // array_init supplies the types of initialized static arrays.
                // Local instance reference slots are known from Class.
                // Imported instance fields use the provider's layout.
                if let Some((slot, offset)) = applet_class
                    .applet_slot(0)
                    .and_then(|slot| Some((slot, method_offset(slot)?)))
                {
                    starts.push((
                        offset,
                        Entry::Method(MethodSignature {
                            invocation: Invocation::Virtual(slot),
                            arguments: Shared::from([MethodType::This, MethodType::Object]),
                            result: Some(MethodType::Short),
                        }),
                    ));
                }
                // The framework export fixes the signature of this Applet
                // override even when the CAP omits its Descriptor (§6.14).
                if let Some((slot, offset)) = applet_class
                    .applet_slot(5)
                    .and_then(|slot| Some((slot, method_offset(slot)?)))
                {
                    starts.push((
                        offset,
                        Entry::Method(MethodSignature {
                            invocation: Invocation::Virtual(slot),
                            arguments: Shared::from([
                                MethodType::This,
                                MethodType::Aid,
                                MethodType::Short,
                            ]),
                            result: Some(MethodType::Interface(shareable)),
                        }),
                    ));
                }
                if let Some(tokens) = interfaces.multi {
                    for (index, token) in tokens.into_iter().enumerate() {
                        starts.push((
                            method_offset(token).ok_or(Error::Encoding)?,
                            Entry::Method(MethodSignature {
                                invocation: Invocation::Virtual(token),
                                arguments: Shared::from([MethodType::This, MethodType::Short]),
                                result: (index == 0).then_some(MethodType::Short),
                            }),
                        ));
                    }
                }
                for (index, slot) in interfaces.process_data.into_iter().enumerate() {
                    if let Some(slot) = slot {
                        use MethodType::{Buffer, Short, This};
                        let arguments: &[MethodType] = if index == 0 {
                            &[This, Buffer, Short, Short]
                        } else {
                            &[This, Buffer, Short, Short, Buffer, Short]
                        };
                        starts.push((
                            method_offset(slot).ok_or(Error::Encoding)?,
                            Entry::Method(MethodSignature {
                                invocation: Invocation::Virtual(slot),
                                arguments: arguments.into(),
                                result: (index == 1).then_some(Short),
                            }),
                        ));
                    }
                }
                if let Some(token) = interfaces.uninstall {
                    starts.push((
                        method_offset(token).ok_or(Error::Encoding)?,
                        Entry::Method(MethodSignature {
                            invocation: Invocation::Virtual(token),
                            arguments: Shared::from([MethodType::This]),
                            result: None,
                        }),
                    ));
                }
                let (ctor, access) = if let Some(inferred) = &stripped {
                    let access = inferred.methods(index, modules, &helper_classes, &mut starts)?;
                    (inferred.constructors[index], access)
                } else {
                    let mut internal = entries.iter().filter_map(|entry| match *entry {
                        [6, 0, hi, lo] => Some(usize::from(u16::from_be_bytes([hi, lo]))),
                        _ => None,
                    });
                    let ctor = internal.next().ok_or(Error::Unsupported)?;
                    if internal.any(|offset| offset != ctor) {
                        return Err(Error::Unsupported);
                    }
                    (ctor, MemberAccess::default())
                };
                starts.push((ctor, Entry::Constructor));
                starts.sort_unstable_by_key(|s| s.0);
                let mut table = InterfaceTable::default();
                for &id in interfaces.declared.keys() {
                    table.implementations.insert((None, id), Vec::new());
                    table.parents.insert(
                        id,
                        imports_table.parents.get(&id).cloned().unwrap_or_default(),
                    );
                }
                if interfaces.shareable {
                    table
                        .implementations
                        .insert((None, u16::from_be_bytes([framework, 2])), Vec::new());
                }
                if !interface_ids.is_empty() || components[10].is_some() {
                    stripped_interfaces::link(
                        &applet_class,
                        &interface_ids,
                        parents,
                        components[10],
                        shareable,
                        starts
                            .iter()
                            .filter(|(offset, _)| !access.sibling_methods.contains(offset)),
                        &mut table,
                    )?;
                }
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
                    for &interface in helper.interfaces.declared.keys() {
                        table
                            .implementations
                            .insert((Some(id), interface), Vec::new());
                        table.parents.entry(interface).or_insert_with(|| {
                            imports_table
                                .parents
                                .get(&interface)
                                .cloned()
                                .unwrap_or_default()
                        });
                    }
                    table.helper_field_ranges.insert(id, 0..fields.len());
                    helper_fields.insert(id, fields);
                }
                (
                    {
                        stripped_instance_fields(
                            class_offset,
                            (field_count, first_ref..first_ref + ref_count),
                            scalar_int,
                            entries,
                            methods,
                            narrow,
                            wide,
                        )?
                    },
                    stripped_static_fields(image_size, &image, entries, methods, wide, true)?,
                    access,
                    helper_fields,
                    table,
                )
            };
        if stripped.is_some() && modules.len() == 1 {
            // Refine only previously erased fields and parameters. A helper's
            // constructor can store an argument whose type comes from its caller.
            let mut previous = None;
            let recovered_fields = loop {
                let fields = stripped_applets::fields::recover(
                    methods,
                    &starts,
                    entries,
                    &member_access,
                    imported,
                    class_offset,
                )?;
                if previous.as_ref() == Some(&fields) {
                    break fields;
                }
                stripped_applets::arguments::recover(
                    methods,
                    &mut starts,
                    entries,
                    &fields,
                    class_offset,
                    &static_fields,
                    imported,
                )?;
                previous = Some(fields);
            };
            for ((class, slot), ty) in recovered_fields {
                let layout = if class == class_offset {
                    field_types.as_mut()
                } else {
                    helper_fields.get_mut(&class)
                };
                if let Some(field @ FieldType::Object) =
                    layout.and_then(|f| f.get_mut(usize::from(slot)))
                {
                    *field = ty;
                }
            }
        }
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
        interface_table.file_view_class = uicc_access.map(view_class);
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
            if let Some(package) = globalplatform {
                for (class, slot) in [0, 8].into_iter().zip(interfaces.process_data) {
                    if let Some(token) = slot {
                        let method = resolve_callback(token)?;
                        interface_table.implementations.insert(
                            (None, u16::from_be_bytes([package, class])),
                            alloc::vec![method],
                        );
                    }
                }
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
        let interface_table = Shared::new(interface_table);
        let constructor_offset = starts
            .iter()
            .find_map(|(offset, entry)| (*entry == Entry::Constructor).then_some(*offset));
        // RMI keeps one implementation-private word after the last CAP field.
        let storage_cells = field_types
            .as_ref()
            .map_or(usize::from(field_count), Vec::len);
        let private_cells = usize::from(interface_table.remote_applet_class.is_some());
        let field_count = u8::try_from(storage_cells - private_cells).map_err(|_| Error::Limit)?;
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

#[cfg(test)]
mod tests;
