//! Java Card math extension for unsigned BCD conversion and byte parity.
use super::{util, ExceptionClass, HeapArray, MethodType, Value};
use util::UtilError;

/// Decode unsigned binary or packed decimal without accepting an invalid digit.
pub(super) fn magnitude(bytes: &[u8], bcd: bool) -> Option<u64> {
    bytes.iter().try_fold(0u64, |n, &byte| {
        let (radix, digit) = if bcd {
            let (hi, lo) = (byte >> 4, byte & 15);
            if hi > 9 || lo > 9 {
                return None;
            }
            (100, hi * 10 + lo)
        } else {
            (256, byte)
        };
        n.checked_mul(radix)?.checked_add(u64::from(digit))
    })
}

/// Return the shortest big-endian encoding, including one byte for zero.
pub(super) fn encode(mut n: u64, bcd: bool, output: &mut [u8; 10]) -> &[u8] {
    let mut start = output.len();
    loop {
        start -= 1;
        output[start] = if bcd {
            let pair = (n % 100) as u8;
            n /= 100;
            ((pair / 10) << 4) | (pair % 10)
        } else {
            let low = n as u8;
            n >>= 8;
            low
        };
        if n == 0 {
            return &output[start..];
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum MathMethod {
    SetParity,
    Maximum,
    ToHex,
    ToBcd,
    IsBcd,
}

impl MathMethod {
    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::SetParity => &[Buffer, Short, Short, Short],
            Self::Maximum => &[],
            Self::IsBcd => &[Buffer, Short, Short],
            Self::ToBcd | Self::ToHex => &[Buffer, Short, Short, Buffer, Short],
        }
    }

    pub(super) fn returns_value(self) -> bool {
        !matches!(self, Self::SetParity)
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &mut [u8],
        arrays: &mut [HeapArray],
    ) -> Result<(Option<i16>, Option<usize>), UtilError> {
        use Value::Short;
        let arithmetic = || UtilError::Raised(ExceptionClass::Arithmetic);
        if matches!(self, Self::Maximum) {
            return Ok((Some(8), None));
        }
        let [source, Short(offset), Short(len), rest @ ..] = args else {
            return Err(UtilError::InvalidArguments);
        };
        if matches!(self, Self::SetParity) {
            let [Short(even)] = rest else {
                return Err(UtilError::InvalidArguments);
            };
            let bytes = util::write(*source, buffer, arrays)?;
            let range = util::range(*offset, *len, bytes.len())?;
            let changed = match source {
                Value::Array(id, _) if !range.is_empty() => Some(*id),
                _ => None,
            };
            for byte in &mut bytes[range] {
                let high = *byte & 0xfe;
                let odd = high.count_ones() & 1 != 0;
                *byte = high | u8::from(odd == (*even != 0));
            }
            return Ok((None, changed));
        }
        let bytes = util::read(*source, buffer, arrays)?;
        let src = &bytes[util::range(*offset, *len, bytes.len())?];
        if src.is_empty() {
            return Err(arithmetic());
        }
        let valid = |b: &u8| b >> 4 < 10 && b & 15 < 10;
        if matches!(self, Self::IsBcd) {
            return Ok((Some(i16::from(src.iter().all(valid))), None));
        }
        let [dest, Short(at)] = rest else {
            return Err(UtilError::InvalidArguments);
        };
        // Stage the result for overlapping ranges and all-or-nothing writes.
        let to_bcd = matches!(self, Self::ToBcd);
        if to_bcd && src.len() > 8 {
            return Err(arithmetic());
        }
        let value = magnitude(src, !to_bcd).ok_or_else(arithmetic)?;
        let mut staged = [0; 10];
        let result = encode(value, to_bcd, &mut staged);
        let output = util::write(*dest, buffer, arrays)?;
        let count = result.len() as i16;
        let range = util::range(*at, count, output.len())?;
        output[range].copy_from_slice(result);
        let changed = if let Value::Array(id, _) = dest {
            Some(*id)
        } else {
            None
        };
        Ok((Some(count), changed))
    }
}
