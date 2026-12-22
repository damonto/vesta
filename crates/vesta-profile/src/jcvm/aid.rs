//! The immutable AID value of a registered applet or of an applet-allocated AID.
use super::{
    util, ExceptionClass, Exec, Execution, FieldType, HeapObject, InterfaceTable, Value, FAULT,
};
use crate::Error;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cell::Cell;

pub(crate) const SLOTS: usize = 9;
pub(super) struct Name {
    bytes: [u8; 16],
    len: usize,
}

impl Name {
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn from_object(object: &HeapObject) -> Option<Self> {
        let [length, words @ ..] = object.fields.get(..SLOTS)? else {
            return None;
        };
        let len = usize::try_from(length.get()).ok()?;
        if !(5..=16).contains(&len) || words.len() != 8 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (pair, cell) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(words) {
            pair.copy_from_slice(&cell.get().to_be_bytes());
        }
        bytes[len..]
            .iter()
            .all(|&b| b == 0)
            .then_some(Self { bytes, len })
    }

    pub(super) fn resolve(cx: &Execution<'_>, value: Value) -> Result<Self, util::UtilError> {
        match value {
            Value::Null => Err(util::UtilError::Raised(ExceptionClass::NullPointer)),
            Value::Aid(id) => {
                let name = cx
                    .environment
                    .aids
                    .get(id)
                    .filter(|s| (5..=16).contains(&s.len()))
                    .ok_or(util::UtilError::InvalidArguments)?;
                let mut bytes = [0u8; 16];
                bytes[..name.len()].copy_from_slice(name);
                Ok(Self {
                    bytes,
                    len: name.len(),
                })
            }
            Value::Object(id) => cx
                .objects
                .get(id)
                .filter(|o| {
                    o.class.is_some()
                        && o.class == cx.environment.interfaces.and_then(|t| t.aid_class)
                })
                .and_then(Self::from_object)
                .ok_or(util::UtilError::InvalidArguments),
            _ => Err(util::UtilError::InvalidArguments),
        }
    }
}

pub(super) fn validate(object: &HeapObject) -> crate::Result<()> {
    Name::from_object(object).map(|_| ()).ok_or(Error::Encoding)
}

pub(super) fn construct(cx: &mut Execution<'_>, args: &[Value]) -> Result<(), util::UtilError> {
    let [Value::Object(id), source, Value::Short(offset), Value::Short(length)] = args else {
        return Err(util::UtilError::InvalidArguments);
    };
    if !(5..=16).contains(length) {
        cx.raise_with_reason(ExceptionClass::System, 1);
        return Ok(());
    }
    let input = util::read(*source, cx.buffer, cx.arrays)?;
    let name = &input[util::range(*offset, *length, input.len())?];
    let object = cx
        .objects
        .get(*id)
        .ok_or(util::UtilError::InvalidArguments)?;
    let [len, words @ ..] = object.fields.as_slice() else {
        return Err(util::UtilError::InvalidArguments);
    };
    len.set(*length);
    for (pair, slot) in name.chunks(2).zip(words) {
        slot.set(i16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    Ok(())
}

// Keep package roots in the same word image as CAP statics so transaction,
// installation and persistence atomicity cover the scalar and its referent.
// An immutable name and a package-unique identity suffice even after the
// writer's instance heap has been compacted. Each instance interns its views.
const ID_WORDS: usize = 4;
const RECORD: usize = SLOTS + ID_WORDS;

#[derive(Default)]
pub(crate) struct StaticLayout {
    field_count: usize,
    roots: Vec<usize>,
}

impl StaticLayout {
    pub(crate) fn new(fields: &[(usize, FieldType)]) -> crate::Result<Self> {
        let layout = Self {
            field_count: fields.len() + fields.iter().filter(|f| f.1 == FieldType::Int).count(),
            roots: fields
                .iter()
                .enumerate()
                .filter_map(|(i, f)| (f.1 == FieldType::Aid).then_some(i))
                .collect(),
        };
        if layout.field_count + layout.extra_slots() > usize::from(u16::MAX) {
            return Err(Error::Limit);
        }
        Ok(layout)
    }

    pub(crate) fn extra_slots(&self) -> usize {
        if self.roots.is_empty() {
            0
        } else {
            ID_WORDS + RECORD * self.roots.len()
        }
    }

    pub(crate) fn object_slots(&self) -> usize {
        if self.roots.is_empty() {
            SLOTS
        } else {
            RECORD
        }
    }

    pub(crate) fn contains(&self, index: usize) -> bool {
        self.roots.binary_search(&index).is_ok()
    }

    fn root_offset(&self, i: usize) -> usize {
        self.field_count + ID_WORDS + i * RECORD
    }

    pub(super) fn existed_before(&self, obj: &HeapObject, class: Option<u16>, old: &[i16]) -> bool {
        if self.roots.is_empty() || class.is_none() || obj.class != class {
            return false;
        }
        let id = identity(&obj.fields);
        id != 0 && id <= decode_id(old[self.field_count..].iter().copied())
    }

    pub(crate) fn validate_image(
        &self,
        words: &[[u8; 2]],
        class: Option<u16>,
        instances: impl Iterator<Item = impl core::ops::Deref<Target = Vec<HeapObject>>>,
    ) -> crate::Result<()> {
        if self.roots.is_empty() {
            return Ok(());
        }
        let high = decode_id(
            words[self.field_count..]
                .iter()
                .copied()
                .map(i16::from_be_bytes),
        );
        let mut seen = BTreeMap::new();
        for (i, &index) in self.roots.iter().enumerate() {
            let start = self.root_offset(i);
            let record = &words[start..start + RECORD];
            if i16::from_be_bytes(words[index]) != -1 {
                if record.iter().any(|w| *w != [0; 2]) {
                    return Err(Error::Encoding);
                }
                continue;
            }
            let id = decode_id(record[SLOTS..].iter().copied().map(i16::from_be_bytes));
            let len = usize::from(u16::from_be_bytes(record[0]));
            let name = core::array::from_fn::<_, SLOTS, _>(|i| i16::from_be_bytes(record[i]));
            if !(5..=16).contains(&len)
                || id == 0
                || id > high
                || record[1..SLOTS].as_flattened()[len..]
                    .iter()
                    .any(|&b| b != 0)
                || seen.insert(id, name).is_some_and(|old| old != name)
            {
                return Err(Error::Encoding);
            }
        }
        for heap in instances {
            let mut local = BTreeSet::new();
            for obj in heap.iter().filter(|o| o.class == class) {
                let id = identity(&obj.fields);
                if id == 0 {
                    continue;
                }
                let name = core::array::from_fn(|i| obj.fields[i].get());
                if id > high
                    || !local.insert(id)
                    || seen.insert(id, name).is_some_and(|old| old != name)
                {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(())
    }
}

fn decode_id(words: impl Iterator<Item = i16>) -> u64 {
    words
        .take(ID_WORDS)
        .fold(0, |acc, word| acc << 16 | u64::from(word as u16))
}

fn identity(fields: &[Cell<i16>]) -> u64 {
    decode_id(fields.iter().skip(SLOTS).map(Cell::get))
}

pub(super) fn access_static(
    cx: &mut Execution<'_>,
    table: &InterfaceTable,
    index: usize,
    value: Option<Value>,
) -> Exec<Option<Value>> {
    let layout = &table.static_aids;
    let slot = layout.roots.binary_search(&index).map_err(|_| FAULT)?;
    let words = cx.environment.statics;
    let root = words.get(index).ok_or(FAULT)?;
    let offset = layout.root_offset(slot);
    let record = words.get(offset..offset + RECORD).ok_or(FAULT)?;
    if let Some(value) = value {
        let word = if let Value::Object(id) = value {
            let obj = cx
                .objects
                .get(id)
                .filter(|o| o.class == table.aid_class && o.fields.len() == RECORD)
                .ok_or(FAULT)?;
            validate(obj).map_err(|_| FAULT)?;
            if identity(&obj.fields) == 0 {
                let high = &words[layout.field_count..layout.field_count + ID_WORDS];
                let Some(next) = decode_id(high.iter().map(Cell::get)).checked_add(1) else {
                    cx.raise_with_reason(ExceptionClass::System, 5);
                    return Ok(None);
                };
                for ((h, slot), bytes) in high
                    .iter()
                    .zip(&obj.fields[SLOTS..])
                    .zip(next.to_be_bytes().as_chunks::<2>().0)
                {
                    let w = i16::from_be_bytes(*bytes);
                    h.set(w);
                    slot.set(w);
                }
                cx.dirty.set(true);
            }
            for (dst, src) in record.iter().zip(&obj.fields) {
                dst.set(src.get());
            }
            -1
        } else {
            let (kind, word) = value.persistent_reference(cx.pins).ok_or(FAULT)?;
            if word != 0 && kind != FieldType::Aid {
                return Err(FAULT);
            }
            for field in record {
                field.set(0);
            }
            word
        };
        root.set(word);
        if let Some(dirty) = cx.environment.static_dirty {
            dirty.set(true);
        }
        return Ok(None);
    }
    if root.get() != -1 {
        return Ok(Some(
            Value::from_reference(FieldType::Aid, root.get()).ok_or(FAULT)?,
        ));
    }
    let id = identity(record);
    if let Some(i) = cx
        .objects
        .iter()
        .position(|o| o.class == table.aid_class && identity(&o.fields) == id)
    {
        return Ok(Some(Value::Object(i)));
    }
    if cx.objects.len() >= super::MAX_OBJECTS
        || cx.remaining_heap_bytes() < RECORD * size_of::<i16>()
    {
        cx.raise_with_reason(ExceptionClass::System, 5);
        return Ok(None);
    }
    let idx = cx.objects.len();
    cx.objects.push(HeapObject {
        class: table.aid_class,
        fields: record.to_vec(),
        ..Default::default()
    });
    Ok(Some(Value::Object(idx)))
}
