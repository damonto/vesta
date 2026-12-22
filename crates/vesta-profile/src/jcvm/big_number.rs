//! BigNumber uses the VM's ordinary transactional object fields. The first
//! word stores the constructor capacity and two four-word integers follow.
use super::{math, util, Error, ExceptionClass, Execution, HeapObject, MethodType, Value};
use core::cell::Cell;
use util::UtilError;

pub(crate) const SLOTS: usize = 9;

struct MagnitudeFields<'a> {
    size: &'a Cell<i16>,
    maximum: &'a [Cell<i16>; 4],
    value: &'a [Cell<i16>; 4],
}

impl<'a> MagnitudeFields<'a> {
    fn from_object(object: &'a HeapObject) -> Option<Self> {
        let (size, tail) = object.fields.split_first()?;
        let (maximum, tail) = tail.split_first_chunk()?;
        Some(Self {
            size,
            maximum,
            value: tail.try_into().ok()?,
        })
    }
}

fn number(words: &[Cell<i16>]) -> u64 {
    words
        .iter()
        .fold(0, |n, w| (n << 16) | u64::from(w.get() as u16))
}
fn store(words: &[Cell<i16>], mut n: u64) {
    for word in words.iter().rev() {
        word.set(n as i16);
        n >>= 16;
    }
}
fn capacity(bytes: i16) -> Option<u64> {
    (1..=8)
        .contains(&bytes)
        .then(|| u64::MAX >> (8 * (8 - bytes)))
}
pub(super) fn validate(object: &HeapObject) -> Result<(), Error> {
    let fields = MagnitudeFields::from_object(object).ok_or(Error::Encoding)?;
    let max = number(fields.maximum);
    let limit = capacity(fields.size.get()).ok_or(Error::Encoding)?;
    (number(fields.value) <= max && max <= limit)
        .then_some(())
        .ok_or(Error::Encoding)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    Construct,
    Maximum,
    Init,
    Add,
    Subtract,
    Multiply,
    CompareObject,
    CompareBytes,
    Write,
    Length,
    Reset,
}
impl Method {
    pub(super) fn virtual_method(token: u8) -> Result<Self, Error> {
        Ok(match token {
            1 => Self::Maximum,
            2 => Self::Init,
            3 => Self::Add,
            4 => Self::Subtract,
            5 => Self::Multiply,
            6 => Self::CompareObject,
            7 => Self::CompareBytes,
            8 => Self::Write,
            9 => Self::Length,
            10 => Self::Reset,
            _ => return Err(Error::Unsupported),
        })
    }
    pub(super) fn arguments(
        self,
        owner: u16,
    ) -> impl DoubleEndedIterator<Item = MethodType> + ExactSizeIterator {
        use MethodType::{Buffer, Helper, Short};
        let (first, len) = match self {
            Self::Reset => (Short, 0),
            Self::CompareObject => (Helper(owner), 1),
            Self::Length | Self::Construct => (Short, 1),
            _ => (Buffer, 4),
        };
        [first, Short, Short, Short].into_iter().take(len)
    }
    pub(super) fn returns_value(self) -> bool {
        matches!(
            self,
            Self::Length | Self::CompareObject | Self::CompareBytes
        )
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        cx: &mut Execution<'_>,
    ) -> Result<Option<i16>, UtilError> {
        use Value::Short;
        let [Value::Object(id), args @ ..] = args else {
            return Err(UtilError::InvalidArguments);
        };
        let object = cx.objects.get(*id).ok_or(UtilError::InvalidArguments)?;
        let MagnitudeFields {
            size,
            maximum,
            value,
        } = MagnitudeFields::from_object(object).ok_or(UtilError::InvalidArguments)?;
        let current = number(value);
        let arithmetic = || UtilError::Raised(ExceptionClass::Arithmetic);
        let format = |f: i16| match f {
            1 => Ok(true),
            2 => Ok(false),
            _ => Err(arithmetic()),
        };
        match (self, args) {
            (Self::Construct, [Short(bytes)]) => {
                let cap = capacity(*bytes).ok_or_else(arithmetic)?;
                size.set(*bytes);
                store(maximum, cap);
            }
            (Self::Reset, []) => store(value, 0),
            (Self::Length, [Short(f)]) => {
                return Ok(Some(
                    math::encode(current, format(*f)?, &mut [0; 10]).len() as i16
                ));
            }
            (Self::CompareObject, [Value::Null]) => {
                return Err(UtilError::Raised(ExceptionClass::NullPointer));
            }
            (Self::CompareObject, [Value::Object(other)]) => {
                let other = cx.objects.get(*other).ok_or(UtilError::InvalidArguments)?;
                let fields =
                    MagnitudeFields::from_object(other).ok_or(UtilError::InvalidArguments)?;
                return Ok(Some(current.cmp(&number(fields.value)) as i16));
            }
            (Self::Write, [dest, Short(off), Short(len), Short(f)]) => {
                let out = util::write(*dest, cx.buffer, cx.arrays)?;
                let range = util::range(*off, *len, out.len())?;
                let mut buf = [0; 10];
                let bytes = math::encode(current, format(*f)?, &mut buf);
                let pad = range
                    .len()
                    .checked_sub(bytes.len())
                    .ok_or_else(arithmetic)?;
                let (prefix, data) = out[range.clone()].split_at_mut(pad);
                prefix.fill(0);
                data.copy_from_slice(bytes);
                cx.record_mutation(util::mutation(*dest, range, false));
                return Ok(None);
            }
            (_, [src, Short(off), Short(len), Short(f)]) => {
                let bytes = util::read(*src, cx.buffer, cx.arrays)?;
                let input = &bytes[util::range(*off, *len, bytes.len())?];
                if input.is_empty() {
                    return Err(arithmetic());
                }
                let bcd = format(*f)?;
                let operand = match math::magnitude(input, bcd) {
                    Some(n) => n,
                    // A valid, larger-than-u64 operand always exceeds the stored value.
                    None if !bcd || input.iter().all(|b| b >> 4 < 10 && b & 15 < 10) => {
                        return match self {
                            Self::CompareBytes => Ok(Some(-1)),
                            Self::Multiply if current == 0 => Ok(None),
                            _ => Err(arithmetic()),
                        };
                    }
                    None => return Err(arithmetic()),
                };
                let limit = number(maximum);
                match self {
                    Self::Maximum
                        if operand >= current
                            && operand <= capacity(size.get()).ok_or_else(arithmetic)? =>
                    {
                        store(maximum, operand)
                    }
                    Self::CompareBytes => return Ok(Some(current.cmp(&operand) as i16)),
                    _ => {
                        let next = match self {
                            Self::Init => Some(operand),
                            Self::Add => current.checked_add(operand),
                            Self::Subtract => current.checked_sub(operand),
                            Self::Multiply => current.checked_mul(operand),
                            _ => None,
                        }
                        .filter(|&n| n <= limit)
                        .ok_or_else(arithmetic)?;
                        store(value, next);
                    }
                }
            }
            _ => return Err(UtilError::InvalidArguments),
        }
        cx.dirty.set(true);
        Ok(None)
    }
}
