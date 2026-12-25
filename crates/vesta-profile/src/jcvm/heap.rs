//! Track array lifetimes, heap charges and native object invariants.
use super::*;

/// The reference and length survive a reset even when the elements do not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Lifetime {
    #[default]
    Persistent = 0,
    Reset = 1,
    Deselect = 2,
}
impl Lifetime {
    pub(crate) fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Persistent),
            1 => Some(Self::Reset),
            2 => Some(Self::Deselect),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ArrayKind {
    #[default]
    Byte = 0,
    Boolean = 0x40,
    Short = 0x80,
    Int = 0x10,
    Reference = 0xc0,
}

impl ArrayKind {
    /// The snapshot stores the number of elements as an unsigned Java short.
    pub(crate) fn read_snapshot_length(self, input: &mut &[u8]) -> Result<usize> {
        let (count, rest) = input.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        let count = u16::from_be_bytes(*count);
        if count > i16::MAX as u16 {
            return Err(Error::Encoding);
        }
        *input = rest;
        Ok(usize::from(count) * self.width())
    }

    /// Array type constant used by the Java Card framework allocation APIs.
    pub(super) fn from_framework_type(value: i8) -> Option<Self> {
        match value {
            1 => Some(Self::Boolean),
            2 => Some(Self::Byte),
            3 => Some(Self::Short),
            4 => Some(Self::Int),
            5 => Some(Self::Reference),
            _ => None,
        }
    }

    pub(crate) fn width(self) -> usize {
        match self {
            Self::Boolean | Self::Byte => 1,
            Self::Short | Self::Reference => 2,
            Self::Int => 4,
        }
    }
}

/// CAP-initialized primitive array. Its stable heap index preserves object
/// identity across package instances, while the package image owns the bytes.
pub(crate) struct StaticArray {
    pub ty: FieldType,
    pub start: usize,
    pub len: usize,
}

impl StaticArray {
    pub fn heap_view(&self) -> HeapArray {
        HeapArray {
            kind: self.ty.array_kind().expect("linked primitive array"),
            bytes: alloc::vec![0; self.len],
            ..Default::default()
        }
    }

    pub fn load(&self, array: &mut HeapArray, words: &[core::cell::Cell<i16>]) {
        for (bytes, word) in array.bytes.chunks_mut(2).zip(&words[self.start..]) {
            bytes.copy_from_slice(&word.get().to_be_bytes()[..bytes.len()]);
        }
    }

    pub fn save(&self, array: &HeapArray, words: &[core::cell::Cell<i16>]) -> bool {
        let mut changed = false;
        for (bytes, slot) in array.bytes.chunks(2).zip(&words[self.start..]) {
            let word = i16::from_be_bytes([bytes[0], bytes.get(1).copied().unwrap_or(0)]);
            changed |= slot.replace(word) != word;
        }
        changed
    }
}

#[derive(Clone, Default)]
pub(crate) struct HeapArray {
    pub package_id: Option<Shared<i16>>,
    /// Package class reference for anewarray. None denotes Object[] or a primitive array.
    pub component: Option<u16>,
    pub global: bool,
    /// Caller heap slot while a Shareable method borrows a global primitive array.
    /// A vacant view may be reused until the next collection renumbers local slots.
    pub peer_global: Option<usize>,
    pub global_elements: global_arrays::Elements,
    pub read_only: bool,
    pub kind: ArrayKind,
    pub bytes: Vec<u8>,
    pub lifetime: Lifetime,
}
impl HeapArray {
    pub(crate) fn write_snapshot_length(&self, output: &mut Vec<u8>) {
        let count = self.bytes.len() / self.kind.width();
        output.extend((count as u16).to_be_bytes());
    }

    pub(super) fn writable(&mut self) -> core::result::Result<&mut [u8], ExceptionClass> {
        if self.read_only {
            return Err(ExceptionClass::Security);
        }
        Ok(&mut self.bytes)
    }
}

#[derive(Default)]
pub(crate) struct HeapObject {
    pub package_id: Option<Shared<u16>>,
    pub class: Option<u16>,
    pub fields: Vec<core::cell::Cell<i16>>,
    pub(crate) mac: Option<alloc::boxed::Box<dyn signature::MacStream>>,
}

pub(crate) fn instance_payload(
    objects: &[HeapObject],
    arrays: &[HeapArray],
    registry: Option<u16>,
    runtime: Option<usize>,
) -> (usize, usize) {
    let fields = objects
        .iter()
        .map(|obj| {
            if obj.class.is_some() && obj.class == registry {
                registry::BASE_FIELDS
            } else {
                obj.fields.len()
            }
        })
        .sum::<usize>()
        * size_of::<i16>();
    let mut persistent = fields;
    let mut volatile = 0;
    for (i, array) in arrays.iter().enumerate() {
        if Some(i) == runtime || array.peer_global.is_some() {
            continue;
        }
        if array.lifetime == Lifetime::Persistent {
            persistent += array.bytes.len();
        } else {
            volatile += array.bytes.len();
        }
    }
    (persistent, volatile)
}

pub(crate) fn instance_usage(
    payload: (usize, usize),
    fields: usize,
    engines: usize,
    pins: &[OwnerPin],
    interfaces: Option<&InterfaceTable>,
) -> crate::security_domain::LoadMemory {
    let static_bytes: usize = interfaces.map_or(0, |i| i.static_arrays.iter().map(|a| a.len).sum());
    crate::security_domain::LoadMemory {
        nonvolatile: (payload.0 - static_bytes
            + fields * size_of::<i16>()
            + engines
            + pins.iter().map(OwnerPin::allocated_bytes).sum::<usize>())
            as u32,
        volatile: payload.1 as u32,
    }
}

pub(crate) fn validate_tlv_graph(
    objects: &[HeapObject],
    arrays: &[HeapArray],
    interfaces: &InterfaceTable,
) -> Result<()> {
    if let Some(package) = interfaces.tlv_package {
        ber_tag::constructed::validate_graph(objects, arrays, package)?;
    }
    Ok(())
}

impl HeapObject {
    pub(super) fn private_bytes(&self) -> Option<usize> {
        let [index] = self.fields.as_slice() else {
            return None;
        };
        usize::try_from(index.get()).ok()?.checked_sub(1)
    }

    pub(crate) fn validate_native_state(
        &self,
        interfaces: &InterfaceTable,
        arrays: &[HeapArray],
        objects: &[HeapObject],
        applet_word: Option<i16>,
    ) -> Result<()> {
        if let Some(class) = self
            .class
            .filter(|id| Some(*id) == interfaces.dispatcher_class)
        {
            return dispatcher::validate(self, arrays, objects, interfaces, class & 0xff00);
        }
        if interfaces.rmi_service_offset(self.class).is_some() {
            rmi::validate(self, arrays, objects, interfaces, applet_word)?;
        }
        if matches!(self.class.map(u16::to_be_bytes),Some([p,0]) if Some(p)==interfaces.geo_package)
        {
            return geo::validate(self, arrays);
        }
        if self.class.is_some_and(|id| interfaces.is_file_view(id)) {
            return file_view::validate(self, arrays);
        }
        if self.class.is_some() && self.class == interfaces.aid_class {
            return aid::validate(self);
        }
        if self.class.is_some() && self.class == interfaces.registry_class {
            return registry::validate(self);
        }
        if handler::is_native(self.class, interfaces.toolkit_package) {
            return handler::validate(self, arrays);
        }
        if let Some([package, 4]) = self.class.map(u16::to_be_bytes) {
            if Some(package) == interfaces.tlv_package {
                return ber_tag::primitive::validate(self, arrays);
            }
        }
        if self.class.is_some()
            && (self.class == interfaces.counter_class || self.class == interfaces.duration_class)
        {
            let array = self
                .private_bytes()
                .and_then(|i| arrays.get(i))
                .ok_or(Error::Encoding)?;
            return (array.kind == ArrayKind::Byte
                && !array.read_only
                && !array.global
                && (1..=8).contains(&array.bytes.len())
                && (self.class != interfaces.duration_class || array.bytes.len() == 8))
                .then_some(())
                .ok_or(Error::Encoding);
        }
        if self.class.is_some() && self.class == interfaces.cipher_class {
            return cipher::validate(self, arrays, objects, interfaces.security_package);
        }
        if let Some([pkg, 15]) = self.class.map(u16::to_be_bytes) {
            if Some(pkg) == interfaces.security_package {
                return signature::validate(self, objects, pkg);
            }
        }
        if interfaces.is_secret_key(self.class) {
            return secret_key::validate(self, arrays);
        }
        if self.class.is_some() && self.class == interfaces.big_number_class {
            return big_number::validate(self);
        }
        if let Some([package, 3 | 5]) = self.class.map(u16::to_be_bytes) {
            if Some(package) == interfaces.tlv_package {
                return ber_tag::object_api::validate_state(self);
            }
        }
        Ok(())
    }
}
