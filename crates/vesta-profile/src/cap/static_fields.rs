//! Decode static images and infer layouts for stripped CAP files.
use super::*;

/// Compact CAP static image, VM §6.11. Initialized arrays head the reference segment.
pub(super) struct StaticImage<'a> {
    pub(super) references: usize,
    pub(super) arrays: Vec<(FieldType, &'a [u8])>,
    pub(super) defaults: usize,
    pub(super) initialized: &'a [u8],
}

impl<'a> StaticImage<'a> {
    pub(super) fn read(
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

    pub(super) fn values(&self, fields: &[(usize, FieldType)]) -> Result<Vec<i16>> {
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
pub(super) fn stripped_instance_fields(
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

pub(super) fn stripped_layout(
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
pub(super) fn stripped_static_fields(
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
pub(super) enum StaticFieldOwner {
    Applet,
    Library,
}

pub(super) fn shareable_static_type(ty: FieldType, imports: Imports) -> bool {
    match ty {
        FieldType::Interface(id) => match id.to_be_bytes() {
            [p, 0] if Some(p) == imports.uicc_access => true,
            [p, 10 | 20 | 23] if Some(p) == imports.security => true,
            _ => false,
        },
        FieldType::Helper(id) => Some(id) == imports.crypto.map(|p| u16::from_be_bytes([p, 1])),
        _ => false,
    }
}

pub(super) fn described_static_fields(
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
        let supported = match owner {
            StaticFieldOwner::Library => ty.reference() || flags & 0x10 == 0,
            StaticFieldOwner::Applet if ty.array_kind().is_some() => true,
            StaticFieldOwner::Applet if flags & 0x10 != 0 => false,
            StaticFieldOwner::Applet => match ty {
                // The descriptor checker must prove Object[] from the pool
                // before publishing a non-exported, erased reference.
                FieldType::Object => flags & 5 == 0,
                FieldType::Aid | FieldType::Resources | FieldType::Helper(0..=0x7fff) => true,
                FieldType::Interface(id)
                    if imports
                        .toolkit
                        .is_some_and(|package| id.to_be_bytes() == [package, 9]) =>
                {
                    true
                }
                _ => !ty.reference() || shareable_static_type(ty, imports),
            },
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
