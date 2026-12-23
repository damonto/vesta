//! BERTag objects use the ordinary Java object heap. Two private field words
//! store the class (one-based, zero for empty) and the unsigned tag number.
use super::{util, Failure, Method, Tag};
use crate::jcvm::{ExceptionClass, Execution, HeapObject, MethodType, Value, MAX_OBJECTS};
use crate::{Error, Result};
use alloc::vec;
use util::UtilError;

pub(in crate::jcvm) fn validate_state(object: &HeapObject) -> Result<()> {
    let [class, number] = object.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    match (class.get(), number.get()) {
        (0, 0) | (1..=4, 0..=i16::MAX) => Ok(()),
        _ => Err(Error::Encoding),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    Factory,
    Size,
    Encode,
    Number,
    Constructed,
    Class,
    Equals,
    InitBytes,
    InitNumber,
}

#[derive(Clone, Copy)]
pub(in crate::jcvm) struct Call {
    pub(in crate::jcvm) owner: u16,
    op: Operation,
    pub(in crate::jcvm) virtual_token: Option<u8>,
}

impl Call {
    pub(in crate::jcvm) fn resolve(
        package: u8,
        class: u8,
        token: u8,
        factory: bool,
    ) -> Result<Self> {
        use Operation::*;
        let op = match (factory, token) {
            (true, 1) => Factory,
            (false, 1) => Size,
            (false, 2) => Encode,
            (false, 3) => Number,
            (false, 4) => Constructed,
            (false, 5) => Class,
            (false, 6) => Equals,
            (false, 7) => InitBytes,
            (false, 8) => InitNumber,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            owner: u16::from_be_bytes([package, class]),
            op,
            virtual_token: (!factory).then_some(token),
        })
    }

    pub(in crate::jcvm) fn reads_object(self) -> bool {
        matches!(
            self.op,
            Operation::Size
                | Operation::Number
                | Operation::Constructed
                | Operation::Class
                | Operation::Equals
        )
    }

    fn class(self, token: u8) -> u16 {
        (self.owner & 0xff00) | u16::from(token)
    }

    pub(in crate::jcvm) fn is_factory(self) -> bool {
        self.op == Operation::Factory
    }

    pub(in crate::jcvm) fn arguments(
        self,
    ) -> impl DoubleEndedIterator<Item = MethodType> + ExactSizeIterator {
        use MethodType::{Buffer, Helper, Short};
        let (types, n) = match self.op {
            Operation::Factory | Operation::InitBytes | Operation::Encode => ([Buffer, Short], 2),
            Operation::InitNumber => ([Short, Short], 2),
            Operation::Equals => ([Helper(self.class(1)), Short], 1),
            _ => ([Short, Short], 0),
        };
        types.into_iter().take(n)
    }

    pub(in crate::jcvm) fn result(self) -> Option<MethodType> {
        match self.op {
            Operation::InitBytes | Operation::InitNumber => None,
            Operation::Factory => Some(MethodType::Helper(self.class(1))),
            _ => Some(MethodType::Short),
        }
    }

    fn parse(
        cx: &Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<(i16, bool, i16), Failure> {
        let [source, Value::Short(off)] = args else {
            return Err(UtilError::InvalidArguments.into());
        };
        let bytes = util::read(*source, cx.buffer, cx.arrays)?;
        let at = util::range(*off, 0, bytes.len())?.start;
        let tag = Tag::parse(&bytes[at..])?;
        Ok((
            i16::from(tag.first >> 6),
            tag.first & 0x20 != 0,
            tag.number.ok_or(Failure::Tlv(2))?,
        ))
    }

    pub(in crate::jcvm) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<Option<Value>, Failure> {
        use Operation::*;
        use Value::Short;
        if self.is_factory() {
            let (class, constructed, number) = Self::parse(cx, args)?;
            if cx.objects.len() >= MAX_OBJECTS || cx.remaining_heap_bytes() < 2 * size_of::<i16>() {
                cx.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            let id = cx.objects.len();
            cx.objects.push(HeapObject {
                class: Some(self.class(if constructed { 3 } else { 5 })),
                fields: vec![(class + 1).into(), number.into()],
                ..Default::default()
            });
            return Ok(Some(Value::Object(id)));
        }
        let [Value::Object(id), args @ ..] = args else {
            return Err(UtilError::InvalidArguments.into());
        };
        let obj = cx.objects.get(*id).ok_or(UtilError::InvalidArguments)?;
        let [class_slot, number_slot] = obj.fields.as_slice() else {
            return Err(UtilError::InvalidArguments.into());
        };
        let constructed = obj.class == Some(self.class(3));
        let (class, number) = (class_slot.get() - 1, number_slot.get());
        let n = match (self.op, args) {
            (Equals, [other]) => {
                let equal = match other {
                    Value::Object(index) => cx.objects.get(*index).is_some_and(|other| {
                        obj.class == other.class && obj.fields == other.fields
                    }),
                    _ => false,
                };
                i16::from(equal)
            }
            (InitBytes | InitNumber, _) => {
                let (class, number) = if self.op == InitBytes {
                    let (class, input_constructed, n) = Self::parse(cx, args)?;
                    if constructed != input_constructed {
                        return Err(Failure::Tlv(5));
                    }
                    (class, n)
                } else {
                    let [Short(class), Short(n)] = args else {
                        return Err(UtilError::InvalidArguments.into());
                    };
                    if !(0..=3).contains(class) || *n < 0 {
                        return Err(Failure::Tlv(1));
                    }
                    (*class, *n)
                };
                class_slot.set(class + 1);
                number_slot.set(number);
                cx.dirty.set(true);
                return Ok(None);
            }
            _ if class < 0 => return Err(Failure::Tlv(3)),
            (Size, []) => match number {
                0..31 => 1,
                31..128 => 2,
                128..16384 => 3,
                _ => 4,
            },
            (Class, []) => class,
            (Constructed, []) => i16::from(constructed),
            (Number, []) => number,
            (Encode, [out, off]) => {
                let (n, mutation) = Method::Encode.invoke(
                    &[
                        Short(class),
                        Short(i16::from(constructed)),
                        Short(number),
                        *out,
                        *off,
                    ],
                    cx.buffer,
                    cx.arrays,
                )?;
                cx.record_mutation(mutation);
                n
            }
            _ => return Err(UtilError::InvalidArguments.into()),
        };
        Ok(Some(Short(n)))
    }
}
