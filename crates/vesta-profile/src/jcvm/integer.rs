//! Scalar Java Card int instructions. An int occupies two frame words.
use super::{Error, ExceptionClass, Exec, Result, ShortOp, Value, WordSize, FAULT};
use alloc::vec::Vec;

#[derive(Clone, Copy)]
pub(super) enum IntegerOp {
    Push(i32),
    Load(usize),
    Store(usize),
    Increment(usize, i32),
    Negate,
    FromShort,
    ToShort,
    ToByte,
    Compare,
    Binary(ShortOp),
}

impl Value {
    pub(super) fn integer(self) -> Exec<i32> {
        match self {
            Value::Int(n) => Ok(n),
            _ => Err(FAULT),
        }
    }
}

impl IntegerOp {
    pub(super) fn decode(
        opcode: u8,
        mut byte: impl FnMut() -> Result<u8>,
        locals: usize,
    ) -> Result<Self> {
        use IntegerOp::*;
        let op = match opcode {
            9..=15 => Push(i32::from(opcode) - 10),
            0x12 => Push(i32::from(byte()? as i8)),
            0x13 => Push(i32::from(i16::from_be_bytes([byte()?, byte()?]))),
            0x14 => Push(i32::from_be_bytes([byte()?, byte()?, byte()?, byte()?])),
            0x17 => Load(byte()?.into()),
            0x20..=0x23 => Load((opcode - 0x20).into()),
            0x2a => Store(byte()?.into()),
            0x33..=0x36 => Store((opcode - 0x33).into()),
            0x42 => Binary(ShortOp::Add),
            0x44 => Binary(ShortOp::Sub),
            0x46 => Binary(ShortOp::Mul),
            0x48 => Binary(ShortOp::Div),
            0x4a => Binary(ShortOp::Rem),
            0x4c => Negate,
            0x4e => Binary(ShortOp::Shl),
            0x50 => Binary(ShortOp::Shr),
            0x52 => Binary(ShortOp::Ushr),
            0x54 => Binary(ShortOp::And),
            0x56 => Binary(ShortOp::Or),
            0x58 => Binary(ShortOp::Xor),
            0x5a => Increment(byte()?.into(), i32::from(byte()? as i8)),
            0x97 => Increment(
                byte()?.into(),
                i32::from(i16::from_be_bytes([byte()?, byte()?])),
            ),
            0x5c => FromShort,
            0x5d => ToByte,
            0x5e => ToShort,
            0x5f => Compare,
            _ => return Err(Error::Unsupported),
        };
        if matches!(op, Load(i) | Store(i) | Increment(i, _) if i + 1 >= locals) {
            return Err(Error::Encoding);
        }
        Ok(op)
    }

    pub(super) fn execute(
        self,
        stack: &mut Vec<Value>,
        locals: &mut [Option<Value>],
        raised: &mut Option<ExceptionClass>,
    ) -> Exec<()> {
        let mut pop = || stack.pop().ok_or(FAULT);
        let result = match self {
            Self::Push(n) => Value::Int(n),
            Self::Load(i) => Value::Int(locals[i].ok_or(FAULT)?.integer()?),
            Self::Store(i) => {
                Value::Int(pop()?.integer()?).store(locals, i);
                return Ok(());
            }
            Self::Increment(i, delta) => {
                let n = locals[i].ok_or(FAULT)?.integer()?;
                Value::Int(n.wrapping_add(delta)).store(locals, i);
                return Ok(());
            }
            Self::Negate => Value::Int(pop()?.integer()?.wrapping_neg()),
            Self::FromShort => Value::Int(i32::from(pop()?.short()?)),
            Self::ToShort => Value::Short(pop()?.integer()? as i16),
            Self::ToByte => Value::Short(i16::from(pop()?.integer()? as i8)),
            Self::Compare => {
                let y = pop()?.integer()?;
                Value::Short(pop()?.integer()?.cmp(&y) as i16)
            }
            Self::Binary(op) => {
                let y = pop()?.integer()?;
                let x = pop()?.integer()?;
                let n = match op {
                    ShortOp::Add => x.wrapping_add(y),
                    ShortOp::Sub => x.wrapping_sub(y),
                    ShortOp::Mul => x.wrapping_mul(y),
                    ShortOp::Div | ShortOp::Rem if y == 0 => {
                        *raised = Some(ExceptionClass::Arithmetic);
                        return Ok(());
                    }
                    ShortOp::Div => x.wrapping_div(y),
                    ShortOp::Rem => x.wrapping_rem(y),
                    ShortOp::Shl => x.wrapping_shl(y as u32),
                    ShortOp::Shr => x.wrapping_shr(y as u32),
                    ShortOp::Ushr => (x as u32).wrapping_shr(y as u32) as i32,
                    ShortOp::And => x & y,
                    ShortOp::Or => x | y,
                    ShortOp::Xor => x ^ y,
                };
                Value::Int(n)
            }
        };
        stack.push(result);
        Ok(())
    }
}

/// Native methods of javacardx.framework.util.intx.JCint (package version 1.0).
#[derive(Clone, Copy)]
pub(super) enum Intx {
    FromBytes,
    FromShorts,
    Get,
    Set,
}

impl Intx {
    pub(super) fn from_token(token: u8) -> Result<Self> {
        Ok(match token {
            0 => Self::FromBytes,
            1 => Self::FromShorts,
            2 => Self::Get,
            3 => Self::Set,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn arguments(self) -> &'static [super::MethodType] {
        use super::MethodType::{Buffer, Int, Short};
        match self {
            Self::FromBytes => &[Short, Short, Short, Short],
            Self::FromShorts => &[Short, Short],
            Self::Get => &[Buffer, Short],
            Self::Set => &[Buffer, Short, Int],
        }
    }

    pub(super) fn result(self) -> super::MethodType {
        match self {
            Self::Set => super::MethodType::Short,
            _ => super::MethodType::Int,
        }
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        cx: &mut super::Execution<'_>,
    ) -> core::result::Result<Value, super::util::UtilError> {
        use super::util::{self, UtilError};
        use Value::{Int, Short};
        match (self, args) {
            (Self::FromBytes, &[Short(a), Short(b), Short(c), Short(d)]) => {
                Ok(Int(i32::from_be_bytes([
                    a as u8, b as u8, c as u8, d as u8,
                ])))
            }
            (Self::FromShorts, &[Short(high), Short(low)]) => {
                Ok(Int((i32::from(high) << 16) | i32::from(low as u16)))
            }
            (Self::Get, &[source, Short(offset)]) => {
                let bytes = util::read(source, cx.buffer, cx.arrays)?;
                let range = util::range(offset, 4, bytes.len())?;
                Ok(Int(i32::from_be_bytes(
                    bytes[range]
                        .try_into()
                        .map_err(|_| UtilError::InvalidArguments)?,
                )))
            }
            (Self::Set, &[dest, Short(offset), Int(value)]) => {
                let bytes = util::write(dest, cx.buffer, cx.arrays)?;
                let range = util::range(offset, 4, bytes.len())?;
                bytes[range.clone()].copy_from_slice(&value.to_be_bytes());
                let end = range.end as i16;
                cx.record_mutation(util::mutation(dest, range, false));
                Ok(Short(end))
            }
            _ => Err(UtilError::InvalidArguments),
        }
    }
}
