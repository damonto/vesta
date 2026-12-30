//! Link compact CAP components carried by SAIP loadBlockObject.
mod classes;
mod components;
mod descriptors;
mod framework_api;
mod gp_api;
mod imports;
mod library;
mod link;
mod remote;
mod scalar_library;
mod security_api;
mod static_fields;
mod stripped_applets;
mod stripped_interfaces;

use classes::*;
use imports::*;
use static_fields::*;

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

// JCVM §6.10. The first method starts immediately after the exception table.
// Both offsets and handler targets are relative to the Method component body.
fn method_header(methods: &[u8]) -> Result<(usize, &[[u8; 8]])> {
    let mut input = methods;
    let count = usize::from(bytes(&mut input, 1)?[0]);
    let handlers = bytes(&mut input, 8 * count)?.as_chunks::<8>().0;
    Ok((methods.len() - input.len(), handlers))
}

fn exception_handlers<'a>(methods: &'a [u8], pool: &[[u8; 4]]) -> Result<Cow<'a, [[u8; 8]]>> {
    let (first_method, handlers) = method_header(methods)?;
    let mut canonical = Cow::Borrowed(handlers);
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
                    | MethodType::UiccSystemException
                    | MethodType::SuspendException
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

enum InstanceFieldOwner {
    Class(u16),
    WordOffset,
}

fn instance_field_types(
    field_descriptors: &[[u8; 7]],
    owner: InstanceFieldOwner,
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
        let expected = match owner {
            InstanceFieldOwner::Class(offset) => offset,
            InstanceFieldOwner::WordOffset => u16::from(slot) * 2,
        };
        if flags & !0x17 != 0
            || !matches!(flags & 7, 0 | 1 | 2 | 4)
            || u16::from_be_bytes([hi, lo]) != expected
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
    reason_exception_classes: [Option<u16>; 12],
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

/// ETSI TS 102 241 version for the UICC API packages in SGP.22 Table 2.
/// Annex C maps this release to uicc.access 1.2, uicc.system 1.2 and uicc.toolkit 1.12.
pub const TS_102_241_VERSION: [u8; 3] = [17, 0, 0];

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
    SuspendResume,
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
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x12, 0, 0, 0] => (Toolkit, 12),
            [0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x10, 0, 0] => {
                (UsimAccess, 3)
            }
            [0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x20, 0, 0] => {
                (Usat, 11)
            }
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x13, 0, 0, 0] => (UiccSystem, 2),
            // TS 102 241 Table C.6. The v17.0.0 EXP incorrectly uses 0x14,
            // allocated to uicc.scws by TS 102 588 Table C.1.
            [0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x17, 0, 0, 0] => (SuspendResume, 0),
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

#[cfg(test)]
mod tests;
