//! Package object fields use positive object IDs, negative primitive array IDs
//! and zero for null. These IDs are independent of instance heap slots.
use super::{ArrayKind, FieldType, HeapArray, InterfaceTable, MAX_HEAP_BYTES, MAX_OBJECTS};
use crate::{Error, Result, Shared};
use alloc::{collections::BTreeMap, vec::Vec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageObject {
    pub(crate) id: Shared<u16>,
    pub(crate) class: u16,
    pub(crate) fields: Vec<i16>,
    pub(crate) owner: Option<Shared<[u8]>>,
}

impl PackageObject {
    pub(super) fn matches_field(&self, ty: FieldType, table: &InterfaceTable) -> bool {
        match ty {
            FieldType::Object => true,
            FieldType::Helper(class) => table.is_subclass(self.class, class),
            FieldType::Interface(interface) => table
                .implementations
                .contains_key(&(Some(self.class), interface)),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PackageObjects(pub(crate) BTreeMap<u16, PackageObject>);

impl PackageObjects {
    pub(crate) fn class_schema<'a>(
        class: u16,
        schemas: &'a BTreeMap<u16, Vec<FieldType>>,
        table: &InterfaceTable,
    ) -> Result<&'a [FieldType]> {
        // The instance snapshot uses FFFF for java.lang.Object, which declares no fields.
        if class == u16::MAX || table.opaque_native(Some(class)) {
            return Ok(&[]);
        }
        if table.abstract_helpers.contains(&class)
            || table.applet_family.contains(&class)
            || table.remote_classes.contains_key(&class)
            || table.rmi_service_offset(Some(class)).is_some()
        {
            return Err(Error::Encoding);
        }
        if let Some(definition) = table.class_imports.get(&class) {
            if definition.abstract_class || definition.lang_parent != 0 {
                return Err(Error::Encoding);
            }
            return schemas
                .get(&class)
                .map(Vec::as_slice)
                .ok_or(Error::Encoding);
        }
        // Local subclasses of java.lang.Object and RuntimeException have
        // no native state. Framework exceptions with a reason slot still
        // require instance-local storage and special rollback handling.
        let root = core::iter::successors(Some(class), |c| table.helper_parents.get(c).copied())
            .last()
            .ok_or(Error::Encoding)?;
        if class >= 0x8000
            || (root >= 0x8000 && Some(root.to_be_bytes()[0]) != table.java_lang)
            || (root >= 0x8000 && !matches!(root.to_be_bytes()[1], 0 | 3))
        {
            return Err(Error::Encoding);
        }
        schemas
            .get(&class)
            .map(Vec::as_slice)
            .ok_or(Error::Encoding)
    }

    /// Check all outgoing edges after all records exist, including back edges.
    fn validate(
        &self,
        schemas: &BTreeMap<u16, Vec<FieldType>>,
        table: &InterfaceTable,
        arrays: &BTreeMap<i16, HeapArray>,
    ) -> Result<()> {
        if self.0.len() > MAX_OBJECTS {
            return Err(Error::Encoding);
        }
        let mut bytes = 0usize;
        for (&id, object) in &self.0 {
            if !(1..=MAX_OBJECTS).contains(&usize::from(id))
                || (table.opaque_native(Some(object.class)) && object.owner.is_none())
            {
                return Err(Error::Encoding);
            }
            let schema = Self::class_schema(object.class, schemas, table)?;
            bytes += object.fields.len() * size_of::<i16>();
            if object.fields.len() != schema.len() || bytes > MAX_HEAP_BYTES {
                return Err(Error::Encoding);
            }
            for (&ty, &word) in schema.iter().zip(&object.fields) {
                if ty.byte() && i8::try_from(word).is_err() {
                    return Err(Error::Encoding);
                }
                if word == 0 || !ty.reference() {
                    continue;
                }
                if let Some(kind) = ty.array_kind() {
                    // Reference arrays cannot be published through object fields.
                    if kind == ArrayKind::Reference
                        || word >= 0
                        || arrays.get(&word).is_none_or(|array| array.kind != kind)
                    {
                        return Err(Error::Encoding);
                    }
                    continue;
                }
                let id = u16::try_from(word).map_err(|_| Error::Encoding)?;
                let target = self.0.get(&id).ok_or(Error::Encoding)?;
                if !target.matches_field(ty, table) {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        if self.0.is_empty() {
            return;
        }
        output.extend(b"JCO1");
        output.extend((self.0.len() as u16).to_be_bytes());
        for (id, object) in &self.0 {
            let encoded = if object.owner.is_some() {
                id | 0x8000
            } else {
                *id
            };
            output.extend(encoded.to_be_bytes());
            output.extend(object.class.to_be_bytes());
            if let Some(aid) = &object.owner {
                output.push(aid.len() as u8);
                output.extend_from_slice(aid);
            }
            for word in &object.fields {
                output.extend(word.to_be_bytes());
            }
        }
    }

    pub(crate) fn decode(
        data: &[u8],
        schemas: &BTreeMap<u16, Vec<FieldType>>,
        table: &InterfaceTable,
        mut remaining: usize,
        arrays: &BTreeMap<i16, HeapArray>,
    ) -> Result<Self> {
        if data.is_empty() {
            return Ok(Self::default());
        }
        let (count, mut tail) = data
            .strip_prefix(b"JCO1")
            .and_then(|bytes| bytes.split_first_chunk::<2>())
            .ok_or(Error::Encoding)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if !(1..=MAX_OBJECTS).contains(&count) {
            return Err(Error::Encoding);
        }
        let mut heap = Self::default();
        for _ in 0..count {
            let ([hi, lo, c1, c2], fields) =
                tail.split_first_chunk::<4>().ok_or(Error::Encoding)?;
            let id = u16::from_be_bytes([*hi, *lo]);
            let (owner, fields) = if id & 0x8000 != 0 {
                let (len, data) = fields.split_first().ok_or(Error::Encoding)?;
                if !(5..=16).contains(len) {
                    return Err(Error::Encoding);
                }
                let (aid, rest) = data
                    .split_at_checked(usize::from(*len))
                    .ok_or(Error::Encoding)?;
                (Some(Shared::from(aid)), rest)
            } else {
                (None, fields)
            };
            let id = id & 0x7fff;
            let class = u16::from_be_bytes([*c1, *c2]);
            let size = Self::class_schema(class, schemas, table)?.len() * size_of::<i16>();
            remaining = remaining.checked_sub(size).ok_or(Error::Encoding)?;
            let (bytes, rest) = fields.split_at_checked(size).ok_or(Error::Encoding)?;
            let object = PackageObject {
                id: Shared::new(id),
                owner,
                class,
                fields: bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(i16::from_be_bytes)
                    .collect(),
            };
            if heap.0.insert(id, object).is_some() {
                return Err(Error::Encoding);
            }
            tail = rest;
        }
        if !tail.is_empty() {
            return Err(Error::Encoding);
        }
        heap.validate(schemas, table, arrays)?;
        Ok(heap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_objects_preserve_local_runtime_exceptions_without_native_state() {
        let schemas = [(7, alloc::vec![FieldType::Short])].into();
        let mut table = InterfaceTable {
            java_lang: Some(0x80),
            helper_parents: [(7, 0x8003)].into(),
            ..Default::default()
        };
        let record = b"JCO1\0\x01\0\x01\0\x07\0\x02";
        let decode = |table: &InterfaceTable| {
            PackageObjects::decode(record, &schemas, table, MAX_HEAP_BYTES, &BTreeMap::new())
        };
        let mut encoded = Vec::new();
        decode(&table).unwrap().encode(&mut encoded);
        assert_eq!(encoded, record);
        table.helper_parents.insert(7, 0x8103);
        assert_eq!(decode(&table), Err(Error::Encoding));
    }

    #[test]
    fn shared_objects_round_trip_cycles_and_validate_all_edges() {
        let (base, derived, unrelated, interface) = (1, 2, 3, 5);
        let table = InterfaceTable {
            helper_parents: [(derived, base)].into(),
            implementations: [((Some(derived), interface), Vec::new())].into(),
            ..Default::default()
        };
        let schemas = [
            (
                base,
                alloc::vec![FieldType::Helper(base), FieldType::Interface(interface)],
            ),
            (
                derived,
                alloc::vec![FieldType::Helper(base), FieldType::Interface(interface)],
            ),
            (unrelated, Vec::new()),
        ]
        .into();
        let graph = PackageObjects(
            [
                (
                    1,
                    PackageObject {
                        owner: None,
                        id: Shared::new(1),
                        class: base,
                        fields: alloc::vec![1, 2],
                    },
                ),
                (
                    2,
                    PackageObject {
                        owner: None,
                        id: Shared::new(2),
                        class: derived,
                        fields: alloc::vec![1, 2],
                    },
                ),
                (
                    3,
                    PackageObject {
                        owner: None,
                        id: Shared::new(3),
                        class: unrelated,
                        fields: Vec::new(),
                    },
                ),
            ]
            .into(),
        );
        let mut encoded = Vec::new();
        graph.encode(&mut encoded);
        assert_eq!(
            PackageObjects::decode(&encoded, &schemas, &table, MAX_HEAP_BYTES, &BTreeMap::new()),
            Ok(graph)
        );
        for (position, wrong) in [
            (6, 0),
            (6, 2048),
            (8, 7),
            (10, 3),
            (12, 1),
            (12, 4),
            (14, 1),
        ] {
            let mut corrupt = encoded.clone();
            corrupt[position..position + 2].copy_from_slice(&u16::to_be_bytes(wrong));
            assert_eq!(
                PackageObjects::decode(
                    &corrupt,
                    &schemas,
                    &table,
                    MAX_HEAP_BYTES,
                    &BTreeMap::new()
                ),
                Err(Error::Encoding)
            );
        }
        assert_eq!(
            PackageObjects::decode(
                &encoded[..encoded.len() - 1],
                &schemas,
                &table,
                MAX_HEAP_BYTES,
                &BTreeMap::new(),
            ),
            Err(Error::Encoding)
        );
        encoded.push(0);
        assert_eq!(
            PackageObjects::decode(&encoded, &schemas, &table, MAX_HEAP_BYTES, &BTreeMap::new()),
            Err(Error::Encoding)
        );
    }
}
