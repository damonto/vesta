use super::database::Result;
use std::fmt::{self, Display};

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Field {
    #[default]
    Absent,
    Integer(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Field {
    pub(super) fn boolean(value: bool) -> Self {
        Self::Integer(i64::from(value))
    }
    pub(super) fn is_true(&self) -> bool {
        matches!(self, Self::Integer(number) if *number != 0)
    }
    pub(super) fn is_false(&self) -> bool {
        matches!(self, Self::Integer(0))
    }

    pub(super) fn compare(
        &self,
        other: &Self,
        predicate: impl FnOnce(&Self, &Self) -> bool,
    ) -> Self {
        if *self == Self::Absent || *other == Self::Absent {
            Self::Absent
        } else {
            Self::boolean(predicate(self, other))
        }
    }
    pub(super) fn between(&self, low: &Self, high: &Self) -> Self {
        self.compare(low, |value, bound| value >= bound)
            .and(self.compare(high, |value, bound| value <= bound))
    }
    pub(super) fn or_value(self, fallback: Self) -> Self {
        if self == Self::Absent {
            fallback
        } else {
            self
        }
    }
    pub(super) fn and(self, other: Self) -> Self {
        if self.is_false() || other.is_false() {
            Self::Integer(0)
        } else if self.is_true() && other.is_true() {
            Self::Integer(1)
        } else {
            Self::Absent
        }
    }
    pub(super) fn or(self, other: Self) -> Self {
        if self.is_true() || other.is_true() {
            Self::Integer(1)
        } else if self.is_false() && other.is_false() {
            Self::Integer(0)
        } else {
            Self::Absent
        }
    }
    pub(super) fn negate(&self) -> Self {
        if *self == Self::Absent {
            Self::Absent
        } else {
            Self::boolean(!self.is_true())
        }
    }
    pub(super) fn arithmetic(
        &self,
        other: &Self,
        operation: impl FnOnce(i64, i64) -> Option<i64>,
    ) -> Result<Self> {
        if *self == Self::Absent || *other == Self::Absent {
            return Ok(Self::Absent);
        }
        Ok(Self::Integer(
            operation(self.number()?, other.number()?).ok_or("card integer overflow")?,
        ))
    }
    pub(super) fn length(&self) -> Result<Self> {
        if *self == Self::Absent {
            return Ok(Self::Absent);
        }
        Ok(Self::Integer(self.size()?))
    }
    pub(super) fn kind(&self) -> Self {
        Self::Text(
            match self {
                Self::Absent => "null",
                Self::Integer(_) => "integer",
                Self::Bytes(_) => "blob",
                Self::Text(_) => "text",
            }
            .into(),
        )
    }
    pub(super) fn slice(&self, first: i64, count: Option<i64>) -> Result<Self> {
        if *self == Self::Absent {
            return Ok(Self::Absent);
        }
        let bytes = self.as_blob()?;
        let start = usize::try_from(first.saturating_sub(1))
            .unwrap_or(0)
            .min(bytes.len());
        let length = count
            .map(usize::try_from)
            .transpose()?
            .unwrap_or(bytes.len());
        Ok(Self::Bytes(
            bytes[start..start.saturating_add(length).min(bytes.len())].to_vec(),
        ))
    }
    pub(super) fn into_bytes(self) -> Result<Self> {
        match self {
            Self::Text(text) => Ok(Self::Bytes(text.into_bytes())),
            Self::Bytes(_) | Self::Absent => Ok(self),
            _ => Err("expected bytes".into()),
        }
    }
    pub(super) fn concatenate(self, other: Self) -> Result<Self> {
        if self == Self::Absent || other == Self::Absent {
            return Ok(Self::Absent);
        }
        let Self::Bytes(mut left) = self.into_bytes()? else {
            return Err("expected bytes".into());
        };
        left.extend_from_slice(other.into_bytes()?.as_blob()?);
        Ok(Self::Bytes(left))
    }
    pub(super) fn number(&self) -> Result<i64> {
        match self {
            Self::Integer(value) => Ok(*value),
            _ => Err("expected an integer in card record".into()),
        }
    }

    pub(crate) fn as_blob(&self) -> Result<&[u8]> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err("expected bytes in card record".into()),
        }
    }

    pub(super) fn take_blob(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(bytes) => Ok(std::mem::take(bytes)),
            _ => Err("expected bytes in card record".into()),
        }
    }

    pub(super) fn text(&self) -> Result<&str> {
        match self {
            Self::Text(text) => Ok(text),
            _ => Err("expected text in card record".into()),
        }
    }

    pub(super) fn size(&self) -> Result<i64> {
        match self {
            Self::Text(text) => Ok(text.chars().count().try_into()?),
            Self::Bytes(bytes) => Ok(bytes.len().try_into()?),
            _ => Err("expected bytes or text in card record".into()),
        }
    }

    pub(super) fn encode(&self, buffer: &mut Vec<u8>) -> Result<()> {
        let bytes = match self {
            Self::Absent => {
                buffer.push(0);
                return Ok(());
            }
            Self::Integer(value) => {
                buffer.push(1);
                buffer.extend(value.to_be_bytes());
                return Ok(());
            }
            Self::Text(text) => {
                buffer.push(2);
                text.as_bytes()
            }
            Self::Bytes(bytes) => {
                buffer.push(3);
                bytes
            }
        };
        buffer.extend(u32::try_from(bytes.len())?.to_be_bytes());
        buffer.extend_from_slice(bytes);
        Ok(())
    }

    pub(super) fn decode(input: &mut &[u8]) -> Result<Self> {
        fn take<'bytes>(input: &mut &'bytes [u8], length: usize) -> Result<&'bytes [u8]> {
            let (bytes, tail) = input
                .split_at_checked(length)
                .ok_or("truncated card record")?;
            *input = tail;
            Ok(bytes)
        }
        let tag = take(input, 1)?[0];
        match tag {
            0 => Ok(Self::Absent),
            1 => Ok(Self::Integer(i64::from_be_bytes(
                take(input, 8)?.try_into()?,
            ))),
            2 | 3 => {
                let length = u32::from_be_bytes(take(input, 4)?.try_into()?) as usize;
                let bytes = take(input, length)?;
                if tag == 2 {
                    Ok(Self::Text(std::str::from_utf8(bytes)?.to_owned()))
                } else {
                    Ok(Self::Bytes(bytes.to_vec()))
                }
            }
            _ => Err("unknown card field encoding".into()),
        }
    }

    #[cfg(test)]
    pub(super) fn hex(&self) -> Result<Self> {
        Ok(Self::Text(
            self.as_blob()?
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect(),
        ))
    }

    pub(super) fn append_key(&self, key: &mut Vec<u8>) {
        let bytes = match self {
            Self::Absent => {
                key.push(0);
                return;
            }
            Self::Integer(value) => {
                key.push(1);
                key.extend((value ^ i64::MIN).to_be_bytes());
                return;
            }
            Self::Text(value) => {
                key.push(2);
                value.as_bytes()
            }
            Self::Bytes(value) => {
                key.push(3);
                value
            }
        };
        for &byte in bytes {
            key.push(byte);
            if byte == 0 {
                key.push(255);
            }
        }
        key.extend([0, 0]);
    }
}

pub(crate) trait EncodeField {
    fn field(&self) -> Result<Field>;
}

pub(crate) trait DecodeField: Sized {
    fn decode_field(field: &Field) -> Result<Self>;
}

impl<T: EncodeField + ?Sized> EncodeField for &T {
    fn field(&self) -> Result<Field> {
        (*self).field()
    }
}

impl<T: EncodeField> EncodeField for Option<T> {
    fn field(&self) -> Result<Field> {
        self.as_ref().map_or(Ok(Field::Absent), EncodeField::field)
    }
}

impl<T: DecodeField> DecodeField for Option<T> {
    fn decode_field(field: &Field) -> Result<Self> {
        if *field == Field::Absent {
            Ok(None)
        } else {
            T::decode_field(field).map(Some)
        }
    }
}

impl EncodeField for [u8] {
    fn field(&self) -> Result<Field> {
        Ok(Field::Bytes(self.to_vec()))
    }
}

impl EncodeField for Vec<u8> {
    fn field(&self) -> Result<Field> {
        self.as_slice().field()
    }
}

impl DecodeField for Vec<u8> {
    fn decode_field(field: &Field) -> Result<Self> {
        Ok(field.as_blob()?.to_vec())
    }
}

impl<const N: usize> EncodeField for [u8; N] {
    fn field(&self) -> Result<Field> {
        self.as_slice().field()
    }
}

impl<const N: usize> DecodeField for [u8; N] {
    fn decode_field(field: &Field) -> Result<Self> {
        Ok(field.as_blob()?.try_into()?)
    }
}

impl EncodeField for str {
    fn field(&self) -> Result<Field> {
        Ok(Field::Text(self.to_owned()))
    }
}

impl EncodeField for String {
    fn field(&self) -> Result<Field> {
        self.as_str().field()
    }
}

impl DecodeField for String {
    fn decode_field(field: &Field) -> Result<Self> {
        Ok(field.text()?.to_owned())
    }
}

impl EncodeField for bool {
    fn field(&self) -> Result<Field> {
        Ok(Field::Integer(i64::from(*self)))
    }
}

impl DecodeField for bool {
    fn decode_field(field: &Field) -> Result<Self> {
        match field.number()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("invalid stored boolean".into()),
        }
    }
}

macro_rules! integers {
    ($($number:ty),+) => {$(
        impl EncodeField for $number {
            fn field(&self) -> Result<Field> { Ok(Field::Integer((*self).try_into()?)) }
        }
        impl DecodeField for $number {
            fn decode_field(field: &Field) -> Result<Self> { Ok(field.number()?.try_into()?) }
        }
    )+};
}
integers!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

#[derive(Debug)]
pub(crate) struct Missing;

impl Display for Missing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("card record does not exist")
    }
}
impl std::error::Error for Missing {}

pub(crate) trait OptionalRecord<T> {
    fn optional(self) -> Result<Option<T>>;
}
impl<T> OptionalRecord<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is::<Missing>() => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row(pub(super) Vec<Field>);

impl Row {
    pub(crate) fn get<I: TryInto<usize>, T: DecodeField>(&self, index: I) -> Result<T> {
        let index = index.try_into().map_err(|_| "invalid card field index")?;
        T::decode_field(self.0.get(index).ok_or("missing card field")?)
    }

    pub(crate) fn get_ref(&self, index: usize) -> Result<&Field> {
        self.0.get(index).ok_or_else(|| "missing card field".into())
    }
}

pub(crate) trait Arguments {
    fn fields(self) -> Result<Vec<Field>>;
}

impl Arguments for &[&dyn EncodeField] {
    fn fields(self) -> Result<Vec<Field>> {
        self.iter().map(EncodeField::field).collect()
    }
}

impl Arguments for [&dyn EncodeField; 0] {
    fn fields(self) -> Result<Vec<Field>> {
        Ok(Vec::new())
    }
}

macro_rules! arrays {
    ($($size:literal),+) => {$(
        impl<T: EncodeField> Arguments for [T; $size] {
            fn fields(self) -> Result<Vec<Field>> { self.iter().map(EncodeField::field).collect() }
        }
    )+};
}
arrays!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);

macro_rules! fields {
    ($($value:expr),* $(,)?) => {
        &[$(&$value as &dyn $crate::storage::fields::EncodeField),*] as &[&dyn $crate::storage::fields::EncodeField]
    };
}
pub(crate) use fields;
