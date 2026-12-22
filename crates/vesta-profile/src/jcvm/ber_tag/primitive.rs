//! PrimitiveBERTLV stores a tag reference, a private persistent byte array and
//! its used length in ordinary VM slots. Reinitializing from a supplied tag
//! retains the reference, so changing that tag changes subsequent encodings.
use super::{encode_tag, object, util, Failure};
use crate::jcvm::{
    ArrayKind, ExceptionClass, Execution, HeapArray, HeapObject, Lifetime, MethodType, Value,
    MAX_ARRAYS, MAX_OBJECTS,
};
use crate::{Error, Result};
use alloc::{vec, vec::Vec};
use util::UtilError;

type CallResult<T> = core::result::Result<T, Failure>;

fn index(word: i16) -> Option<usize> {
    usize::try_from(word).ok()?.checked_sub(1)
}

pub(in crate::jcvm) fn validate(obj: &HeapObject, arrays: &[HeapArray]) -> Result<()> {
    let [tag, data, len] = obj.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    let array = index(data.get())
        .and_then(|i| arrays.get(i))
        .ok_or(Error::Encoding)?;
    if array.kind != ArrayKind::Byte
        || array.lifetime != Lifetime::Persistent
        || array.read_only
        || usize::try_from(len.get())
            .ok()
            .is_none_or(|n| n > array.bytes.len())
        || tag.get() == 0 && len.get() != 0
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub(in crate::jcvm) enum Method {
    Factory,
    InitChild,
    InitChildren,
    AppendChild,
    Delete,
    Find,
    FindNext,
    Construct,
    Encode,
    Tag,
    Length,
    Size,
    InitBytes,
    InitTag,
    Append,
    Replace,
    Value,
}

fn class(owner: u16, token: u8) -> u16 {
    (owner & 0xff00) | u16::from(token)
}

impl Method {
    pub(in crate::jcvm) fn resolve(class: u8, token: u8) -> Result<Self> {
        if class == 2 && token > 5 {
            return Ok(match token {
                6 => Self::InitChild,
                7 => Self::InitChildren,
                8 => Self::AppendChild,
                9 => Self::Delete,
                10 => Self::Find,
                11 => Self::FindNext,
                _ => return Err(Error::Unsupported),
            });
        }
        Ok(match token {
            1 => Self::Encode,
            2 => Self::Tag,
            3 => Self::Length,
            4 => Self::Size,
            5 => Self::InitBytes,
            6 => Self::InitTag,
            7 => Self::Append,
            8 => Self::Replace,
            9 => Self::Value,
            _ => return Err(Error::Unsupported),
        })
    }
    pub(in crate::jcvm) fn arguments(
        self,
        owner: u16,
    ) -> impl ExactSizeIterator<Item = MethodType> + DoubleEndedIterator {
        use MethodType::{Buffer, Helper, Short};
        let (params, n) = match self {
            Self::Factory => ([Buffer, Short, Short, Short], 3),
            Self::InitChild => (
                [
                    Helper(class(owner, 3)),
                    Helper(class(owner, 0)),
                    Short,
                    Short,
                ],
                2,
            ),
            Self::InitChildren => ([Helper(class(owner, 3)), Buffer, Short, Short], 4),
            Self::AppendChild | Self::Delete => (
                [Helper(class(owner, 0)), Short, Short, Short],
                if self == Self::Delete { 2 } else { 1 },
            ),
            Self::Find | Self::FindNext => (
                [
                    Helper(class(owner, 1)),
                    Helper(class(owner, 0)),
                    Short,
                    Short,
                ],
                if self == Self::FindNext { 3 } else { 1 },
            ),
            Self::Construct => ([Short; 4], 1),
            Self::Encode | Self::Value => ([Buffer, Short, Short, Short], 2),
            Self::InitTag => ([Helper(class(owner, 5)), Buffer, Short, Short], 4),
            Self::InitBytes | Self::Append | Self::Replace => ([Buffer, Short, Short, Short], 3),
            _ => ([Short; 4], 0),
        };
        params.into_iter().take(n)
    }
    pub(in crate::jcvm) fn result(self, owner: u16) -> Option<MethodType> {
        match self {
            Self::Construct => None,
            Self::Factory | Self::Find | Self::FindNext => {
                Some(MethodType::Helper(class(owner, 0)))
            }
            Self::Tag => Some(MethodType::Helper(class(owner, 1))),
            _ => Some(MethodType::Short),
        }
    }
    pub(in crate::jcvm) fn invoke(
        self,
        cx: &mut Execution<'_>,
        owner: u16,
        args: &[Value],
    ) -> CallResult<Option<Value>> {
        use Value::{Object, Short};
        if self == Self::Factory {
            return super::constructed::factory(cx, owner, args);
        }
        let [Object(id), args @ ..] = args else {
            return Err(UtilError::InvalidArguments.into());
        };
        let obj = cx.objects.get(*id).ok_or(UtilError::InvalidArguments)?;
        if obj.class == Some(class(owner, 2)) {
            return super::constructed::invoke(self, cx, *id, args);
        }
        let [tag, storage, used] = obj.fields.as_slice() else {
            return Err(UtilError::InvalidArguments.into());
        };
        let tag = index(tag.get());
        if self == Self::Construct {
            let [Short(capacity)] = args else {
                return Err(UtilError::InvalidArguments.into());
            };
            if *capacity < 0 {
                return Err(Failure::Tlv(1));
            }
            if let Some(Value::Array(slot, _)) =
                cx.allocate_array(ArrayKind::Byte, *capacity, Lifetime::Persistent, false)
            {
                cx.objects[*id].fields[1].set((slot + 1) as i16);
                cx.dirty.set(true);
            }
            return Ok(None);
        }
        let storage = index(storage.get()).ok_or(UtilError::InvalidArguments)?;
        let used = usize::try_from(used.get()).map_err(|_| UtilError::InvalidArguments)?;
        let value = cx
            .arrays
            .get(storage)
            .and_then(|a| a.bytes.get(..used))
            .ok_or(UtilError::InvalidArguments)?;
        let tag_ref = || tag.ok_or(Failure::Tlv(4));
        let result = match (self, args) {
            (Self::Tag, []) => return Ok(Some(Object(tag_ref()?))),
            (Self::Length, []) => {
                tag_ref()?;
                used as i16
            }
            (Self::Size, []) => size(tag_size(cx, tag_ref()?)?, used)?,
            (Self::Encode | Self::Value, [dest, Short(off)]) => {
                let mut scratch = [0; 4];
                let tag = tag_bytes(cx, tag_ref()?, &mut scratch)?;
                let encoded = if self == Self::Encode {
                    super::value::encoded(tag, &[], value)?
                } else {
                    size(tag.len(), used)?;
                    value.to_vec()
                };
                let output = util::write(*dest, cx.buffer, cx.arrays)?;
                let len = encoded.len() as i16;
                let range = util::range(*off, len, output.len())?;
                output[range.clone()].copy_from_slice(&encoded);
                cx.record_mutation(util::mutation(*dest, range, false));
                len
            }
            (Self::InitBytes | Self::InitTag | Self::Append | Self::Replace, _) => {
                self.update(cx, *id, args)?
            }
            _ => return Err(UtilError::InvalidArguments.into()),
        };
        Ok(Some(Short(result)))
    }
    /// Validate and stage the entire new representation before the first heap write.
    fn update(self, cx: &mut Execution<'_>, id: usize, args: &[Value]) -> CallResult<i16> {
        use Value::{Object, Short};
        let obj = &cx.objects[id];
        let owner = obj.class.ok_or(UtilError::InvalidArguments)?;
        let [tag, storage, used] = obj.fields.as_slice() else {
            return Err(UtilError::InvalidArguments.into());
        };
        let tag = index(tag.get());
        let storage = index(storage.get()).ok_or(UtilError::InvalidArguments)?;
        let used = usize::try_from(used.get()).map_err(|_| UtilError::InvalidArguments)?;
        let (supplied, src, off, len) = match args {
            [tag, src, Short(off), Short(len)] if self == Self::InitTag => match tag {
                Object(id) => (Some(*id), src, *off, *len),
                Value::Null => return Err(UtilError::Raised(ExceptionClass::NullPointer).into()),
                _ => return Err(UtilError::InvalidArguments.into()),
            },
            [src, Short(off), Short(len)] => (None, src, *off, *len),
            _ => return Err(UtilError::InvalidArguments.into()),
        };
        let input = util::read(*src, cx.buffer, cx.arrays)?;
        let input = &input[util::range(off, len, input.len())?];
        let mut new_tag = None;
        let (tag_id, tag_len, data) = if self == Self::InitBytes {
            let parsed = object(input)?;
            if parsed.constructed() || parsed.size != input.len() {
                return Err(Failure::Tlv(6));
            }
            let t = super::Tag::parse(parsed.tag)?;
            let number = t.number.ok_or(Failure::Tlv(2))?;
            new_tag = Some((i16::from(t.first >> 6) + 1, number));
            (cx.objects.len(), t.size, parsed.value)
        } else {
            let tag = supplied.or(tag).ok_or(Failure::Tlv(4))?;
            (tag, tag_size(cx, tag)?, input)
        };
        let offset = if self == Self::Append { used } else { 0 };
        let length = offset + data.len();
        let total = size(tag_len, length)?;
        // VM arrays have fixed length. Grow by replacing the backing
        // reference. Transaction abort then recovers the original array.
        let grow = length > cx.arrays[storage].bytes.len();
        let required = if grow { length } else { 0 }
            + if new_tag.is_some() {
                2 * size_of::<i16>()
            } else {
                0
            };
        if required > cx.remaining_heap_bytes()
            || (new_tag.is_some() && cx.objects.len() >= MAX_OBJECTS)
            || (grow && cx.application_array_count() >= MAX_ARRAYS)
        {
            return Err(Failure::Tlv(7));
        }
        let data = Vec::from(data);
        if grow {
            let mut bytes = Vec::with_capacity(length);
            bytes.extend_from_slice(&cx.arrays[storage].bytes[..offset]);
            bytes.extend_from_slice(&data);
            cx.arrays.push(HeapArray {
                bytes,
                ..HeapArray::default()
            });
            cx.objects[id].fields[1].set(cx.arrays.len() as i16);
        } else {
            cx.arrays[storage].bytes[offset..length].copy_from_slice(&data);
        }
        if let Some((cls, n)) = new_tag {
            cx.objects.push(HeapObject {
                class: Some(class(owner, 5)),
                fields: vec![cls.into(), n.into()],
                ..Default::default()
            });
        }
        cx.objects[id].fields[0].set((tag_id + 1) as i16);
        cx.objects[id].fields[2].set(length as i16);
        cx.dirty.set(true);
        Ok(total)
    }
}

fn size(tag: usize, len: usize) -> CallResult<i16> {
    let length_size = match len {
        0..128 => 1,
        128..256 => 2,
        _ => 3,
    };
    i16::try_from(tag + length_size + len).map_err(|_| Failure::Tlv(10))
}
fn tag_size(cx: &Execution<'_>, id: usize) -> CallResult<usize> {
    tag_bytes(cx, id, &mut [0; 4]).map(<[u8]>::len)
}
fn tag_bytes<'a>(cx: &Execution<'_>, id: usize, scratch: &'a mut [u8; 4]) -> CallResult<&'a [u8]> {
    let fields = &cx
        .objects
        .get(id)
        .ok_or(UtilError::InvalidArguments)?
        .fields;
    let [class, n] = fields.as_slice() else {
        return Err(UtilError::InvalidArguments.into());
    };
    if class.get() == 0 {
        return Err(Failure::Tlv(3));
    }
    let bytes = encode_tag(class.get() - 1, false, n.get(), scratch);
    if bytes == [0] {
        return Err(Failure::Tlv(5));
    }
    Ok(bytes)
}
