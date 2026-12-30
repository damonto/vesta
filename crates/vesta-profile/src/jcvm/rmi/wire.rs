//! JCRE 3.1 §§8.3.4–8.3.5. All multibyte primitive values use network byte order.
use super::{ArrayKind, DescriptorType, ExceptionClass, Execution, Lifetime, Value};
use alloc::{vec, vec::Vec};

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], u16> {
    let (head, tail) = input.split_at_checked(size).ok_or(3u16)?;
    *input = tail;
    Ok(head)
}

fn array_kind(tag: u8) -> Option<ArrayKind> {
    match tag {
        10 => Some(ArrayKind::Boolean),
        11 => Some(ArrayKind::Byte),
        12 => Some(ArrayKind::Short),
        13 => Some(ArrayKind::Int),
        _ => None,
    }
}

pub(super) fn arguments(
    cx: &mut Execution<'_>,
    signature: &[DescriptorType],
    mut input: &[u8],
) -> Result<Vec<Value>, u16> {
    let mut args = Vec::with_capacity(signature.len());
    for ty in signature {
        let DescriptorType::Primitive(tag) = *ty else {
            return Err(3);
        };
        let value = match tag {
            2 => {
                let b = take(&mut input, 1)?[0];
                if b > 1 {
                    return Err(3);
                }
                Value::Short(b.into())
            }
            3 => Value::Short(i16::from(take(&mut input, 1)?[0] as i8)),
            4 => Value::Short(i16::from_be_bytes(
                take(&mut input, 2)?.try_into().map_err(|_| 3u16)?,
            )),
            5 => Value::Int(i32::from_be_bytes(
                take(&mut input, 4)?.try_into().map_err(|_| 3u16)?,
            )),
            _ => {
                let kind = array_kind(tag).ok_or(3u16)?;
                let n = take(&mut input, 1)?[0];
                if n == 0xff {
                    Value::Null
                } else {
                    let bytes = take(&mut input, usize::from(n) * kind.width())?;
                    if kind == ArrayKind::Boolean && bytes.iter().any(|&b| b > 1) {
                        return Err(3);
                    }
                    let Some(value @ Value::Array(id, _)) =
                        cx.allocate_array(kind, i16::from(n), Lifetime::Reset, true)
                    else {
                        if let Some(class) = cx.raised {
                            cx.take_exception(class);
                        }
                        return Err(4);
                    };
                    cx.arrays[id].bytes.copy_from_slice(bytes);
                    value
                }
            }
        };
        args.push(value);
    }
    if input.is_empty() {
        Ok(args)
    } else {
        Err(3)
    }
}

pub(super) fn result(
    cx: &Execution<'_>,
    ty: DescriptorType,
    value: Option<Value>,
) -> Result<Vec<u8>, u16> {
    let DescriptorType::Primitive(tag) = ty else {
        return Err(5);
    };
    let mut out = vec![0x81];
    match (tag, value) {
        (1, None) => (),
        (2, Some(Value::Short(x))) => out.push(u8::from(x != 0)),
        (3, Some(Value::Short(x))) => out.push(x as u8),
        (4, Some(Value::Short(x))) => out.extend_from_slice(&x.to_be_bytes()),
        (5, Some(Value::Int(x))) => out.extend_from_slice(&x.to_be_bytes()),
        (10..=13, Some(Value::Null)) => out.extend_from_slice(&[0xff, 0xff]),
        (10..=13, Some(Value::Array(id, kind))) if array_kind(tag) == Some(kind) => {
            let bytes = &cx.arrays.get(id).ok_or(5u16)?.bytes;
            if bytes.len() > 254 {
                return Err(5);
            }
            out.push((bytes.len() / kind.width()) as u8);
            out.extend_from_slice(bytes);
        }
        _ => return Err(5),
    }
    Ok(out)
}

pub(super) fn exception(cx: &mut Execution<'_>, class: ExceptionClass) -> Vec<u8> {
    use ExceptionClass::*;
    let tag = match class {
        Throwable => 0,
        Checked => 5,
        Runtime => 9,
        Arithmetic => 1,
        ArrayBounds => 2,
        ArrayStore => 3,
        ClassCast => 4,
        IndexBounds => 6,
        NegativeArraySize => 7,
        NullPointer => 8,
        Security => 10,
        Io => 11,
        Remote => 12,
        ApduError => 0x20,
        Card => 0x21,
        CardRuntime | DateTime | Suci | Geo | SimView | UiccAccess | UiccSystem | Suspend
        | UiccAdmin | Toolkit | String => 0x22,
        Iso => 0x23,
        Pin => 0x24,
        System => 0x25,
        Transaction => 0x26,
        User => 0x27,
        Crypto => 0x30,
        Service => 0x40,
        Tlv => 0x70,
        Util => 0x80,
    };
    let object_reason = cx
        .raised_object
        .and_then(|id| cx.object_exception_reason(id))
        .map(|r| r.get() as u16);
    let reason = object_reason
        .or_else(|| cx.reasons.get(class as usize).copied())
        .unwrap_or(0);
    // JCRE §8.3.5.2 uses a distinct tag for a user-defined subclass.
    let subclass = match cx.take_exception(class) {
        Value::Object(id) => cx
            .objects
            .get(id)
            .and_then(|o| o.class)
            .is_some_and(|class| {
                class < 0x8000
                    || cx
                        .environment
                        .interfaces
                        .is_some_and(|table| table.class_imports.contains_key(&class))
            }),
        _ => false,
    };
    let [hi, lo] = reason.to_be_bytes();
    // Extensions without a wire code are represented by their closest
    // encoded superclass, including when thrown by the native throwIt.
    let inherited_tag = tag == 0x22 && class != CardRuntime;
    vec![
        if subclass || inherited_tag {
            0x83
        } else {
            0x82
        },
        tag,
        hi,
        lo,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcvm::{
        AppletEnvironment, Entry, HeapObject, InstanceFields, InterfaceTable, LibraryClass,
        Program, Shared,
    };

    #[test]
    fn remote_exception_responses_distinguish_platform_classes_from_subclasses() {
        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let table = InterfaceTable {
            java_lang: Some(0x81),
            framework: Some(0x80),
            helper_parents: [(4, 0x8103), (6, 0x8004), (8, 0x8005), (10, 0x8105)].into(),
            class_imports: [(
                0x8200,
                Shared::new(LibraryClass {
                    lang_parent: 3, // java.lang.RuntimeException
                    ..Default::default()
                }),
            )]
            .into(),
            ..Default::default()
        };
        // An ordinary user field is not a framework exception reason.
        let mut objects = [4, 6, 8, 10, 0x8105, 0x8200]
            .into_iter()
            .map(|class| HeapObject {
                class: Some(class),
                fields: vec![42.into()],
                ..Default::default()
            })
            .collect();
        let fields = InstanceFields {
            slots: &[],
            objects: &mut objects,
            arrays: &mut vec![],
            engines: &mut vec![],
            pins: &mut vec![],
        };
        let dirty = false.into();
        let environment = AppletEnvironment {
            interfaces: Some(&table),
            ..Default::default()
        };
        let mut cx = program.instance_execution(fields, &dirty, environment, &mut [], 0);
        for (id, reason, expected) in [
            (Some(0), ExceptionClass::Runtime, [0x83, 9, 0, 0]),
            (Some(1), ExceptionClass::Card, [0x83, 0x21, 0, 42]),
            (Some(2), ExceptionClass::CardRuntime, [0x83, 0x22, 0, 42]),
            (Some(3), ExceptionClass::ArrayBounds, [0x83, 2, 0, 0]),
            (Some(4), ExceptionClass::ArrayBounds, [0x82, 2, 0, 0]),
            (Some(5), ExceptionClass::Runtime, [0x83, 9, 0, 0]),
            (None, ExceptionClass::Io, [0x82, 11, 0, 0]),
            (None, ExceptionClass::Runtime, [0x82, 9, 0, 0]),
            (None, ExceptionClass::Checked, [0x82, 5, 0, 0]),
            (None, ExceptionClass::Throwable, [0x82, 0, 0, 0]),
        ] {
            cx.raised = Some(reason);
            cx.raised_object = id;
            assert_eq!(exception(&mut cx, reason), expected);
            assert!(cx.raised.is_none() && cx.raised_object.is_none());
        }
    }
}
