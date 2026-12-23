//! Java Card framework operations sharing checked byte-array access.
use super::{ArrayKind, ExceptionClass, HeapArray, Value};
use core::{cmp::Ordering, ops::Range};

// Shared by the APDU instance methods and javacardx.apdu.util.APDUUtil.
#[derive(Clone, Copy)]
pub(super) enum ClaMethod {
    Channel,
    SecureMessaging,
    Chaining,
    Interindustry,
    Valid,
}

impl ClaMethod {
    pub(super) fn from_token(token: u8) -> Option<Self> {
        Some(match token {
            0 => Self::Channel,
            1 => Self::SecureMessaging,
            2 => Self::Chaining,
            3 => Self::Interindustry,
            4 => Self::Valid,
            _ => return None,
        })
    }

    pub(super) fn inspect(self, cla: u8) -> u8 {
        let valid = cla != 0xff && cla & 0xe0 != 0x20;
        let basic = cla & 0x40 == 0;
        match self {
            Self::Channel if !valid => 0,
            Self::Channel if basic => cla & 3,
            Self::Channel => 4 + (cla & 15),
            Self::SecureMessaging => {
                u8::from(valid && cla & (if basic { 0x0c } else { 0x20 }) != 0)
            }
            Self::Chaining => u8::from(valid && cla & 0x10 != 0),
            Self::Interindustry => u8::from(cla & 0x80 == 0),
            Self::Valid => u8::from(valid),
        }
    }
}

pub(super) fn arity(token: u8) -> usize {
    match token {
        0..=2 => 5,
        3 | 7 => 4,
        6 => 3,
        _ => 2,
    }
}

#[derive(Debug)]
pub(super) enum UtilError {
    InvalidArguments,
    Raised(ExceptionClass),
}

impl UtilError {
    pub(super) fn raise(self, cx: &mut super::Execution<'_>) -> super::Exec<()> {
        match self {
            Self::Raised(class) => cx.raised = Some(class),
            Self::InvalidArguments => return Err(super::FAULT),
        }
        Ok(())
    }
}

pub(super) fn read<'a>(
    reference: Value,
    buffer: &'a [u8],
    arrays: &'a [HeapArray],
) -> Result<&'a [u8], UtilError> {
    match reference {
        Value::Buffer => Ok(buffer),
        Value::Array(id, ArrayKind::Byte) => arrays
            .get(id)
            .map(|a| a.bytes.as_slice())
            .ok_or(UtilError::InvalidArguments),
        Value::Null => Err(UtilError::Raised(ExceptionClass::NullPointer)),
        _ => Err(UtilError::InvalidArguments),
    }
}

pub(super) fn write<'a>(
    reference: Value,
    buffer: &'a mut [u8],
    arrays: &'a mut [HeapArray],
) -> Result<&'a mut [u8], UtilError> {
    match reference {
        Value::Buffer => Ok(buffer),
        Value::Array(id, ArrayKind::Byte) => {
            let array = arrays.get_mut(id).ok_or(UtilError::InvalidArguments)?;
            array.writable().map_err(UtilError::Raised)
        }
        Value::Null => Err(UtilError::Raised(ExceptionClass::NullPointer)),
        _ => Err(UtilError::InvalidArguments),
    }
}

pub(super) fn store_gp_result(
    cx: &mut super::Execution<'_>,
    dest: Value,
    offset: i16,
    bytes: &[u8],
) -> Result<Option<i16>, UtilError> {
    let count =
        i16::try_from(bytes.len()).map_err(|_| UtilError::Raised(ExceptionClass::ArrayBounds))?;
    let span = range(offset, count, write(dest, cx.buffer, cx.arrays)?.len())?;
    if !cx
        .reserve_peer_elements(dest, span.clone())
        .map_err(|_| UtilError::InvalidArguments)?
    {
        return Ok(None);
    }
    write(dest, cx.buffer, cx.arrays)?[span.clone()].copy_from_slice(bytes);
    cx.record_mutation(mutation(dest, span, false));
    Ok(Some(count))
}

pub(super) type Mutation = (usize, Range<usize>, bool);
pub(super) fn mutation(
    reference: Value,
    range: Range<usize>,
    non_atomic: bool,
) -> Option<Mutation> {
    match reference {
        Value::Array(id, _) if !range.is_empty() => Some((id, range, non_atomic)),
        _ => None,
    }
}

pub(super) fn range(offset: i16, len: i16, size: usize) -> Result<Range<usize>, UtilError> {
    let offset =
        usize::try_from(offset).map_err(|_| UtilError::Raised(ExceptionClass::ArrayBounds))?;
    let len = usize::try_from(len).map_err(|_| UtilError::Raised(ExceptionClass::ArrayBounds))?;
    let end = offset + len;
    if end > size {
        return Err(UtilError::Raised(ExceptionClass::ArrayBounds));
    }
    Ok(offset..end)
}

/// Copy directly between checked byte arrays without allocating a plaintext temporary.
pub(super) fn copy(
    source: (Value, i16),
    destination: (Value, i16),
    length: i16,
    buffer: &mut [u8],
    arrays: &mut [HeapArray],
) -> Result<Range<usize>, UtilError> {
    let (source, from) = source;
    let (destination, to) = destination;
    let src_size = read(source, buffer, arrays)?.len();
    let dst_size = read(destination, buffer, arrays)?.len();
    let src = range(from, length, src_size)?;
    let dst = range(to, length, dst_size)?;
    copy_ranges((source, src), (destination, dst.clone()), buffer, arrays)?;
    Ok(dst)
}

/// Copy checked byte ranges. Both Util and ArrayLogic store primitive
/// components in big-endian order, including for repacked copies.
pub(super) fn copy_ranges(
    (source, src): (Value, Range<usize>),
    (destination, dst): (Value, Range<usize>),
    buffer: &mut [u8],
    arrays: &mut [HeapArray],
) -> Result<(), UtilError> {
    let (input, output): (&[u8], &mut [u8]) = match (source, destination) {
        (Value::Buffer, Value::Buffer) => {
            buffer.copy_within(src, dst.start);
            return Ok(());
        }
        (Value::Array(a, _), Value::Array(b, _)) if a == b => {
            arrays[a]
                .writable()
                .map_err(UtilError::Raised)?
                .copy_within(src, dst.start);
            return Ok(());
        }
        (Value::Buffer, Value::Array(id, _)) => {
            (buffer, arrays[id].writable().map_err(UtilError::Raised)?)
        }
        (Value::Array(id, _), Value::Buffer) => (&arrays[id].bytes, buffer),
        (Value::Array(a, _), Value::Array(b, _)) => {
            let [a, b] = arrays
                .get_disjoint_mut([a, b])
                .map_err(|_| UtilError::InvalidArguments)?;
            (&a.bytes, b.writable().map_err(UtilError::Raised)?)
        }
        _ => return Err(UtilError::InvalidArguments),
    };
    output[dst].copy_from_slice(&input[src]);
    Ok(())
}

pub(super) fn invoke(
    token: u8,
    args: &[Value],
    buffer: &mut [u8],
    arrays: &mut [HeapArray],
) -> Result<(i16, Option<Mutation>), UtilError> {
    use Value::Short;
    match (token, args) {
        (0, [source, Short(src), destination, Short(dst), Short(len)]) => {
            let input = read(*source, buffer, arrays)?;
            let output = read(*destination, buffer, arrays)?;
            let src = range(*src, *len, input.len())?;
            let dst = range(*dst, *len, output.len())?;
            let ordering = match input[src].cmp(&output[dst]) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok((ordering, None))
        }
        (1 | 2, [source, Short(src), destination, Short(dst), Short(len)]) => {
            let dst = copy((*source, *src), (*destination, *dst), *len, buffer, arrays)?;
            Ok((dst.end as i16, mutation(*destination, dst, token == 2)))
        }
        (3 | 7, [array, Short(offset), Short(len), Short(value)]) => {
            let bytes = write(*array, buffer, arrays)?;
            let dst = range(*offset, *len, bytes.len())?;
            bytes[dst.clone()].fill(*value as u8);
            Ok((dst.end as i16, mutation(*array, dst, token == 3)))
        }
        (4, [array, Short(offset)]) => {
            let bytes = read(*array, buffer, arrays)?;
            let src = range(*offset, 2, bytes.len())?;
            Ok((
                i16::from_be_bytes([bytes[src.start], bytes[src.start + 1]]),
                None,
            ))
        }
        (5, [Short(high), Short(low)]) => Ok((i16::from_be_bytes([*high as u8, *low as u8]), None)),
        (6, [array, Short(offset), Short(value)]) => {
            let bytes = write(*array, buffer, arrays)?;
            let dst = range(*offset, 2, bytes.len())?;
            bytes[dst.clone()].copy_from_slice(&value.to_be_bytes());
            Ok((dst.end as i16, mutation(*array, dst, false)))
        }
        _ => Err(UtilError::InvalidArguments),
    }
}

/// Access a permanent runtime-owned AID. A successful copy is an atomic
/// array write, including when the destination belongs to an open transaction.
pub(super) fn aid_method(
    token: u8,
    args: &[Value],
    cx: &mut super::Execution<'_>,
) -> Result<(i16, Option<Mutation>), UtilError> {
    use Value::{Null, Short};
    let Some((&reference, args)) = args.split_first() else {
        return Err(UtilError::InvalidArguments);
    };
    let name = super::aid::Name::resolve(cx, reference)?;
    let aid = name.as_slice();
    match (token, args) {
        (1, [Null]) | (2 | 4, [Null, Short(_), Short(_)]) => Ok((0, None)),
        (1, [other]) => {
            let other = super::aid::Name::resolve(cx, *other)?;
            Ok((i16::from(aid[..5] == other.as_slice()[..5]), None))
        }
        (2 | 4, [source, Short(off), Short(len)]) => {
            let bytes = read(*source, cx.buffer, cx.arrays)?;
            let part = &bytes[range(*off, *len, bytes.len())?];
            Ok((
                i16::from(if token == 2 {
                    aid == part
                } else {
                    aid.starts_with(part)
                }),
                None,
            ))
        }
        _ => {
            let (src, dest, off, len) = match (token, args) {
                (3, [dest, Short(off)]) => (0, *dest, *off, 0),
                (5, [Short(src), dest, Short(off), Short(len)]) => (*src, *dest, *off, *len),
                _ => return Err(UtilError::InvalidArguments),
            };
            let output = write(dest, cx.buffer, cx.arrays)?;
            let source = if len == 0 {
                &aid[range(src, 0, aid.len())?.start..]
            } else {
                &aid[range(src, len, aid.len())?]
            };
            let target = range(off, source.len() as i16, output.len())?;
            output[target.clone()].copy_from_slice(source);
            Ok((source.len() as i16, mutation(dest, target, false)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{Buffer, Short};

    #[test]
    fn get_short_exceptions_reach_applet_handlers() {
        use super::super::{Entry, Imports, Linkage, Program};
        use alloc::vec;

        for (reference, catch_token) in [
            (&[0x01][..], 7),       // null, catch NullPointerException
            (&[0x8d, 0, 0][..], 4), // current buffer, catch IndexOutOfBoundsException
        ] {
            let pool = [
                [6, 0x80, 10, 5], // APDU.getCurrentAPDUBuffer
                [6, 0x80, 16, 4], // Util.getShort
                [1, 0x81, catch_token, 0],
                [6, 0x80, 7, 1], // ISOException.throwIt
            ];
            let mut method = vec![2, 0x20];
            method.extend_from_slice(reference);
            method.push(0x02); // offset -1
            let call = method.len() as u8;
            method.extend([0x8d, 0, 1, 0x3b, 0x7a]);
            let handler = method.len() as u8;
            // Discard the caught exception and return status 1 to prove the handler ran.
            method.extend([0x3b, 0x04, 0x8d, 0, 3]);
            let linkage = Linkage {
                declaring_class: None,
                pool: &pool,
                interfaces: &Default::default(),
                imports: Imports {
                    framework: 0x80,
                    scalar_int: true,
                    java_lang: Some(0x81),
                    ..Imports::default()
                },
                class_offset: 0,
                field_count: 0,
                helper_fields: &alloc::collections::BTreeMap::new(),
                field_types: None,
                static_fields: &[],
                internal_methods: &[],
                constructor_offset: None,
            };
            let program = Program::link_with_locations(
                Entry::Process,
                &method,
                &linkage,
                0,
                &[[0, call, 0, 3, 0, handler, 0, 2]],
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(1));
        }
    }

    #[test]
    fn invalid_range_preserves_destination() {
        let mut bytes = [1, 2, 3];
        for token in 0..=2 {
            for args in [
                [Buffer, Short(0), Buffer, Short(1), Short(3)],
                [Buffer, Short(2), Buffer, Short(0), Short(2)],
                [Buffer, Short(-1), Buffer, Short(0), Short(0)],
                [Buffer, Short(0), Buffer, Short(0), Short(-1)],
            ] {
                assert!(matches!(
                    invoke(token, &args, &mut bytes, &mut []),
                    Err(UtilError::Raised(ExceptionClass::ArrayBounds))
                ));
                assert_eq!(bytes, [1, 2, 3]);
            }
        }
        for (token, args) in [
            (3, &[Buffer, Short(2), Short(2), Short(0)][..]),
            (4, &[Buffer, Short(2)][..]),
            (6, &[Buffer, Short(2), Short(0)][..]),
            (7, &[Buffer, Short(2), Short(2), Short(0)][..]),
        ] {
            assert!(matches!(
                invoke(token, args, &mut bytes, &mut []),
                Err(UtilError::Raised(ExceptionClass::ArrayBounds))
            ));
            assert_eq!(bytes, [1, 2, 3]);
        }
        for token in 0..=2 {
            let result = invoke(
                token,
                &[Buffer, Short(3), Buffer, Short(3), Short(0)],
                &mut bytes,
                &mut [],
            );
            assert_eq!(
                result.ok().map(|r| r.0),
                Some(if token == 0 { 0 } else { 3 })
            );
        }
    }

    #[test]
    fn checks_null_arrays_even_for_zero_length() {
        use Value::Null;
        let mut bytes = [1, 2, 3];
        for token in 0..=2 {
            for args in [
                [Null, Short(0), Buffer, Short(0), Short(0)],
                [Buffer, Short(0), Null, Short(0), Short(0)],
            ] {
                assert!(matches!(
                    invoke(token, &args, &mut bytes, &mut []),
                    Err(UtilError::Raised(ExceptionClass::NullPointer))
                ));
            }
        }
        for (token, args) in [
            (3, &[Null, Short(0), Short(0), Short(0)][..]),
            (4, &[Null, Short(0)][..]),
            (6, &[Null, Short(0), Short(0)][..]),
            (7, &[Null, Short(0), Short(0), Short(0)][..]),
        ] {
            assert!(matches!(
                invoke(token, args, &mut bytes, &mut []),
                Err(UtilError::Raised(ExceptionClass::NullPointer))
            ));
        }
        assert_eq!(bytes, [1, 2, 3]);
    }
}
