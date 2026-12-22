//! Constructed TLVs retain the identities of their tag and immediate children.
//! Their private Object[] participates in the ordinary VM transaction and GC.
use super::{encode_tag, header, primitive::Method, util, Failure};
use crate::jcvm::{
    pack_object, ArrayKind, ExceptionClass, Execution, FieldType, HeapArray, HeapObject, Lifetime,
    Value, MAX_ARRAYS, MAX_OBJECTS,
};
use alloc::{vec, vec::Vec};
use core::ops::Range;
use util::UtilError;

type Result<T> = core::result::Result<T, Failure>;
const INVALID: Failure = Failure::Tlv(1);
const STORAGE: Failure = Failure::Tlv(7);
const EMPTY: Failure = Failure::Tlv(4);
const MALFORMED: Failure = Failure::Tlv(6);
const FAULT: Failure = Failure::Array(UtilError::InvalidArguments);

fn id(value: Value) -> Result<usize> {
    match value {
        Value::Object(id) => Ok(id),
        Value::Null => Err(UtilError::Raised(ExceptionClass::NullPointer).into()),
        _ => Err(FAULT),
    }
}

fn index(word: i16) -> Result<usize> {
    usize::try_from(word)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .ok_or(FAULT)
}

struct Node<'a> {
    tag: Option<usize>,
    data: &'a [u8],
    constructed: bool,
}

fn node<'a>(objects: &[HeapObject], arrays: &'a [HeapArray], id: usize) -> Result<Node<'a>> {
    let obj = objects.get(id).ok_or(FAULT)?;
    let [tag, array, count] = obj.fields.as_slice() else {
        return Err(FAULT);
    };
    let kind = match obj.class.map(u16::to_be_bytes) {
        Some([_, 2]) => ArrayKind::Reference,
        Some([_, 4]) => ArrayKind::Byte,
        _ => return Err(FAULT),
    };
    let storage = arrays.get(index(array.get())?).ok_or(FAULT)?;
    if storage.kind != kind || storage.lifetime != Lifetime::Persistent || storage.read_only {
        return Err(FAULT);
    }
    let used = usize::try_from(count.get()).map_err(|_| FAULT)? * kind.width();
    let tag = match tag.get() {
        0 if used == 0 => None,
        n => Some(index(n)?),
    };
    Ok(Node {
        tag,
        constructed: kind == ArrayKind::Reference,
        data: storage.bytes.get(..used).ok_or(FAULT)?,
    })
}

fn children(bytes: &[u8]) -> impl DoubleEndedIterator<Item = Result<usize>> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&word| id(Value::unpack_reference(i16::from_be_bytes(word)).ok_or(FAULT)?))
}

fn store_child(id: usize) -> Result<[u8; 2]> {
    pack_object(FieldType::Object, (id + 1) as i16)
        .map(i16::to_be_bytes)
        .ok_or(FAULT)
}

/// Check native child lists as a graph before making a restored heap visible.
/// The generic Object[] decoder permits arbitrary object references and cycles;
/// a constructed BER value permits only TLV children in an acyclic graph.
pub(in crate::jcvm) fn validate_graph(
    objects: &[HeapObject],
    arrays: &[HeapArray],
    package: u8,
) -> core::result::Result<(), crate::Error> {
    use crate::Error::Encoding;
    let class = |c| Some(u16::from_be_bytes([package, c]));
    let mut colors = vec![0u8; objects.len()];
    for root in 0..objects.len() {
        if objects[root].class != class(2) || colors[root] == 2 {
            continue;
        }
        let mut work = vec![(root, false)];
        while let Some((id, exit)) = work.pop() {
            if exit {
                colors[id] = 2;
                continue;
            }
            match colors[id] {
                1 => return Err(Encoding),
                2 => continue,
                _ => colors[id] = 1,
            }
            let current = node(objects, arrays, id).map_err(|_| Encoding)?;
            let required = if current.constructed { 3 } else { 5 };
            if let Some(tag) = current.tag {
                if objects
                    .get(tag)
                    .is_none_or(|tag| tag.class != class(required))
                {
                    return Err(Encoding);
                }
            }
            work.push((id, true));
            if current.constructed {
                let slot = index(objects[id].fields[1].get()).map_err(|_| Encoding)?;
                if arrays[slot].bytes[current.data.len()..]
                    .iter()
                    .any(|&b| b != 0)
                {
                    return Err(Encoding);
                }
                for child in children(current.data) {
                    let child = child.map_err(|_| Encoding)?;
                    let cls = objects.get(child).ok_or(Encoding)?.class;
                    if cls != class(2) && cls != class(4) {
                        return Err(Encoding);
                    }
                    work.push((child, false));
                }
            }
        }
    }
    Ok(())
}

fn tag_bytes<'a>(objects: &[HeapObject], id: usize, buf: &'a mut [u8; 4]) -> Result<&'a [u8]> {
    let obj = objects.get(id).ok_or(FAULT)?;
    let [class, number] = obj.fields.as_slice() else {
        return Err(FAULT);
    };
    if class.get() == 0 {
        return Err(Failure::Tlv(3));
    }
    let constructed = obj.class.ok_or(FAULT)?.to_be_bytes()[1] == 3;
    Ok(encode_tag(class.get() - 1, constructed, number.get(), buf))
}

fn length_octets(len: usize) -> Result<([u8; 3], usize)> {
    let n = i16::try_from(len).map_err(|_| Failure::Tlv(10))?;
    let [hi, lo] = n.to_be_bytes();
    Ok(match len {
        0..128 => ([lo, 0, 0], 1),
        128..256 => ([0x81, lo, 0], 2),
        _ => ([0x82, hi, lo], 3),
    })
}

// Use an explicit traversal stack. A DAG may reference one TLV repeatedly.
// Stop once the serialized result exceeds Java Card's signed-short limit.
fn encode_children(cx: &Execution<'_>, list: &[usize], parent: usize) -> Result<Vec<u8>> {
    enum Visit {
        Enter(usize),
        Close(usize, usize),
    }
    let mut work: Vec<_> = list.iter().rev().copied().map(Visit::Enter).collect();
    let mut active = vec![false; cx.objects.len()];
    active[parent] = true;
    let mut output = Vec::new();
    while let Some(visit) = work.pop() {
        match visit {
            Visit::Enter(id) => {
                if *active.get(id).ok_or(FAULT)? {
                    return Err(INVALID);
                }
                let value = node(cx.objects, cx.arrays, id)?;
                output.extend_from_slice(tag_bytes(
                    cx.objects,
                    value.tag.ok_or(EMPTY)?,
                    &mut [0; 4],
                )?);
                if value.constructed {
                    active[id] = true;
                    work.push(Visit::Close(id, output.len()));
                    output.push(0);
                    for child in children(value.data).rev() {
                        work.push(Visit::Enter(child?));
                    }
                } else {
                    let (bytes, used) = length_octets(value.data.len())?;
                    output.extend_from_slice(&bytes[..used]);
                    output.extend_from_slice(value.data);
                }
            }
            Visit::Close(id, offset) => {
                let (bytes, used) = length_octets(output.len() - offset - 1)?;
                output.splice(offset..offset + 1, bytes[..used].iter().copied());
                active[id] = false;
            }
        }
        if output.len() > i16::MAX as usize {
            return Err(Failure::Tlv(10));
        }
    }
    Ok(output)
}

struct Parsed<'a> {
    cls: i16,
    number: i16,
    constructed: bool,
    value: &'a [u8],
    children: Range<usize>,
}

fn read_one<'a>(input: &mut &'a [u8]) -> Result<Parsed<'a>> {
    let (tag, off, len) = header(input)?;
    let (value, rest) = input[off..].split_at_checked(len).ok_or(MALFORMED)?;
    *input = rest;
    Ok(Parsed {
        cls: i16::from(tag.first >> 6) + 1,
        number: tag.number.ok_or(Failure::Tlv(2))?,
        constructed: tag.first & 0x20 != 0,
        value,
        children: 0..0,
    })
}

// Build a flat parse tree and reserve the VM resources before publishing any
// references. Each child follows its parent in the plan, even for nested TLVs.
fn parse(
    cx: &mut Execution<'_>,
    owner: u16,
    input: &[u8],
    receiver: Option<usize>,
    supplied: Option<usize>,
) -> Result<(usize, i16)> {
    let root = if let Some(tag) = supplied {
        let mut scratch = [0; 4];
        let bytes = tag_bytes(cx.objects, tag, &mut scratch)?;
        let t = super::Tag::parse(bytes)?;
        Parsed {
            cls: i16::from(t.first >> 6) + 1,
            number: t.number.ok_or(FAULT)?,
            constructed: true,
            value: input,
            children: 0..0,
        }
    } else {
        let mut rest = input;
        let root = read_one(&mut rest)?;
        if !rest.is_empty() || receiver.is_some() && !root.constructed {
            return Err(MALFORMED);
        }
        root
    };
    let mut plan = vec![root];
    let mut at = 0;
    let mut heap_bytes = 0;
    let mut sizes = Vec::new();
    while at < plan.len() {
        if plan[at].constructed {
            let mut body = plan[at].value;
            let first = plan.len();
            while !body.is_empty() {
                if plan.len() >= MAX_ARRAYS {
                    return Err(STORAGE);
                }
                let child = read_one(&mut body)?;
                plan.push(child);
            }
            plan[at].children = first..plan.len();
        }
        heap_bytes += 10
            + if plan[at].constructed {
                plan[at].children.len() * 2
            } else {
                plan[at].value.len()
            };
        sizes.push(0usize);
        at += 1;
    }
    for i in (0..plan.len()).rev() {
        let n = &plan[i];
        let len = if n.constructed {
            n.children.clone().map(|child| sizes[child]).sum()
        } else {
            n.value.len()
        };
        sizes[i] = encode_tag(n.cls - 1, n.constructed, n.number, &mut [0; 4]).len()
            + length_octets(len)?.1
            + len;
    }
    let total = i16::try_from(sizes[0]).map_err(|_| Failure::Tlv(10))?;
    let start = cx.objects.len();
    let omit_root = usize::from(receiver.is_some());
    let omit_tag = usize::from(supplied.is_some());
    let reuse = if let Some(id) = receiver {
        let slot = index(cx.objects[id].fields[1].get())?;
        (cx.arrays[slot].bytes.len() >= plan[0].children.len() * 2).then_some(slot)
    } else {
        None
    };
    let reused_bytes = if reuse.is_some() {
        plan[0].children.len() * 2
    } else {
        0
    };
    if start + plan.len() * 2 - omit_root - omit_tag > MAX_OBJECTS
        || cx.application_array_count() + plan.len() - usize::from(reuse.is_some()) > MAX_ARRAYS
        || heap_bytes - 6 * omit_root - 4 * omit_tag - reused_bytes > cx.remaining_heap_bytes()
    {
        return Err(STORAGE);
    }
    // Each record is allocated in [tag, TLV] order. A reused root object
    // or supplied root tag takes no slot in this allocation.
    let object_id = |i: usize| {
        if i == 0 {
            receiver.unwrap_or(start + 1 - omit_tag)
        } else {
            start + 2 * i + 1 - omit_root - omit_tag
        }
    };
    let class = |token: u8| (owner & 0xff00) | u16::from(token);
    for (i, n) in plan.into_iter().enumerate() {
        let tag = if let Some(tag) = supplied.filter(|_| i == 0) {
            tag
        } else {
            let tag = cx.objects.len();
            cx.objects.push(HeapObject {
                class: Some(class(if n.constructed { 3 } else { 5 })),
                fields: vec![n.cls.into(), n.number.into()],
                ..Default::default()
            });
            tag
        };
        let (bytes, kind, count) = if n.constructed {
            let mut words = Vec::with_capacity(n.children.len() * 2);
            for child in n.children.clone() {
                words.extend(store_child(object_id(child))?);
            }
            (words, ArrayKind::Reference, n.children.len())
        } else {
            (n.value.to_vec(), ArrayKind::Byte, n.value.len())
        };
        let slot = if let Some(slot) = reuse.filter(|_| i == 0) {
            let storage = &mut cx.arrays[slot].bytes;
            storage[..bytes.len()].copy_from_slice(&bytes);
            storage[bytes.len()..].fill(0);
            slot
        } else {
            cx.arrays.push(HeapArray {
                bytes,
                kind,
                ..Default::default()
            });
            cx.arrays.len() - 1
        };
        let obj = HeapObject {
            class: Some(class(if n.constructed { 2 } else { 4 })),
            fields: vec![
                ((tag + 1) as i16).into(),
                ((slot + 1) as i16).into(),
                (count as i16).into(),
            ],
            ..Default::default()
        };
        if let Some(id) = receiver.filter(|_| i == 0) {
            cx.objects[id] = obj;
        } else {
            cx.objects.push(obj);
        }
    }
    cx.dirty.set(true);
    Ok((object_id(0), total))
}

fn input(cx: &Execution<'_>, src: Value, off: i16, len: i16) -> Result<Vec<u8>> {
    let bytes = util::read(src, cx.buffer, cx.arrays)?;
    Ok(bytes[util::range(off, len, bytes.len())?].to_vec())
}

pub(in crate::jcvm) fn factory(
    cx: &mut Execution<'_>,
    owner: u16,
    args: &[Value],
) -> Result<Option<Value>> {
    let [src, Value::Short(off), Value::Short(len)] = args else {
        return Err(FAULT);
    };
    let bytes = input(cx, *src, *off, *len)?;
    Ok(Some(Value::Object(parse(cx, owner, &bytes, None, None)?.0)))
}

fn occurrence(list: &[usize], wanted: Value, n: i16) -> Result<usize> {
    let wanted = id(wanted)?;
    let skip = usize::try_from(n)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .ok_or(INVALID)?;
    list.iter()
        .enumerate()
        .filter(|(_, id)| **id == wanted)
        .nth(skip)
        .map(|(i, _)| i)
        .ok_or(INVALID)
}

pub(in crate::jcvm) fn invoke(
    method: Method,
    cx: &mut Execution<'_>,
    obj: usize,
    args: &[Value],
) -> Result<Option<Value>> {
    use Value::{Object, Short};
    let owner = cx.objects[obj].class.ok_or(FAULT)?;
    if let (Method::Construct, [Short(cap)]) = (method, args) {
        if *cap < 0 || usize::from(*cap as u16) * 2 > crate::jcvm::MAX_HEAP_BYTES {
            return Err(INVALID);
        }
        if let Some(Value::Array(slot, _)) =
            cx.allocate_array(ArrayKind::Reference, *cap, Lifetime::Persistent, false)
        {
            cx.objects[obj].fields[1].set((slot + 1) as i16);
        }
        return Ok(None);
    }
    if matches!(method, Method::InitBytes | Method::InitChildren) {
        let (tag, args) = if method == Method::InitChildren {
            let [tag, rest @ ..] = args else {
                return Err(FAULT);
            };
            (Some(id(*tag)?), rest)
        } else {
            (None, args)
        };
        let [src, Short(off), Short(len)] = args else {
            return Err(FAULT);
        };
        let bytes = input(cx, *src, *off, *len)?;
        return Ok(Some(Short(parse(cx, owner, &bytes, Some(obj), tag)?.1)));
    }
    let record = node(cx.objects, cx.arrays, obj)?;
    let mut list = children(record.data).collect::<Result<Vec<_>>>()?;
    let mut tag = record.tag;
    match (method, args) {
        (Method::Tag, []) => return Ok(Some(Object(tag.ok_or(EMPTY)?))),
        (Method::Find, [wanted]) | (Method::FindNext, [wanted, _, _]) => {
            let from = if let [_, child, Short(n)] = args {
                occurrence(&list, *child, *n)? + 1
            } else {
                0
            };
            for child in &list[from..] {
                if *wanted != Value::Null {
                    let candidate = node(cx.objects, cx.arrays, *child)?.tag.ok_or(EMPTY)?;
                    let left = cx.objects.get(candidate).ok_or(FAULT)?;
                    let right = &cx.objects[id(*wanted)?];
                    if left.class != right.class || left.fields != right.fields {
                        continue;
                    }
                }
                return Ok(Some(Object(*child)));
            }
            return Ok(Some(Value::Null));
        }
        (Method::InitChild, [new_tag, child]) => {
            tag = Some(id(*new_tag)?);
            list.clear();
            list.push(id(*child)?);
        }
        (Method::AppendChild, [child]) => list.push(id(*child)?),
        (Method::Delete, [child, Short(n)]) => {
            list.remove(occurrence(&list, *child, *n)?);
        }
        (Method::Size | Method::Length, []) | (Method::Encode, [_, Short(_)]) => (),
        _ => return Err(FAULT),
    }
    let tag = tag.ok_or(EMPTY)?;
    let value = encode_children(cx, &list, obj)?;
    if method == Method::Length {
        return Ok(Some(Short(value.len() as i16)));
    }
    let encoded = super::value::encoded(tag_bytes(cx.objects, tag, &mut [0; 4])?, &[], &value)?;
    let size = encoded.len() as i16;
    if let [dest, Short(off)] = args {
        if method == Method::Encode {
            let out = util::write(*dest, cx.buffer, cx.arrays)?;
            let range = util::range(*off, size, out.len())?;
            out[range.clone()].copy_from_slice(&encoded);
            cx.record_mutation(util::mutation(*dest, range, false));
        }
    }
    if matches!(
        method,
        Method::InitChild | Method::AppendChild | Method::Delete
    ) {
        let fields = &cx.objects[obj].fields;
        let mut slot = index(fields[1].get())?;
        let len = list.len() * 2;
        if len > cx.arrays[slot].bytes.len() {
            if cx.application_array_count() >= MAX_ARRAYS || len > cx.remaining_heap_bytes() {
                return Err(STORAGE);
            }
            slot = cx.arrays.len();
            cx.arrays.push(HeapArray {
                kind: ArrayKind::Reference,
                bytes: vec![0; len],
                ..Default::default()
            });
            fields[1].set((slot + 1) as i16);
        }
        let bytes = &mut cx.arrays[slot].bytes;
        for (word, child) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(&list) {
            word.copy_from_slice(&store_child(*child)?);
        }
        bytes[len..].fill(0);
        fields[0].set((tag + 1) as i16);
        fields[2].set(list.len() as i16);
        cx.dirty.set(true);
    }
    Ok(Some(Short(size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restored_child_lists_require_tlv_objects_and_an_acyclic_graph() {
        let package = 0x80;
        let make = |token, words: &[i16]| HeapObject {
            class: Some(u16::from_be_bytes([package, token])),
            fields: words.iter().copied().map(Into::into).collect(),
            ..Default::default()
        };
        let objects = vec![
            make(2, &[2, 1, 2]),
            make(3, &[4, 1]),
            make(4, &[4, 2, 0]),
            make(5, &[1, 4]),
        ];
        let mut arrays = vec![
            HeapArray {
                kind: ArrayKind::Reference,
                bytes: store_child(2).unwrap().repeat(2),
                ..Default::default()
            },
            HeapArray::default(),
        ];
        validate_graph(&objects, &arrays, package).unwrap();
        for invalid in [0, 1, 4] {
            arrays[0].bytes[..2].copy_from_slice(&store_child(invalid).unwrap());
            assert_eq!(
                validate_graph(&objects, &arrays, package),
                Err(crate::Error::Encoding)
            );
        }
    }
}
