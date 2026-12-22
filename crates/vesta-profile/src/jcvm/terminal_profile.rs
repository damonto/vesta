//! ETSI TS 102 241 Annex A, uicc.toolkit.TerminalProfile.
use super::{util, Error, ExceptionClass, Execution, MethodType, Value};

#[derive(Clone, Copy)]
pub(super) enum Method {
    CheckBit,
    CheckMask,
    GetValue,
    Copy,
}

impl Method {
    pub(super) fn resolve(token: u8) -> Result<Self, Error> {
        Ok(match token {
            0 | 2 => Self::CheckBit,
            1 => Self::CheckMask,
            3 => Self::GetValue,
            4 => Self::Copy,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::CheckBit => &[Short],
            Self::CheckMask => &[Buffer, Short, Short],
            Self::GetValue => &[Short, Short],
            Self::Copy => &[Short, Buffer, Short, Short],
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<i16>, util::UtilError> {
        use Value::Short;
        let profile = cx.environment.terminal_profile;
        if profile.is_empty() {
            cx.raise_with_reason(ExceptionClass::Toolkit, 9);
            return Ok(None);
        }
        let bit = |index: i16| -> i16 {
            let index = index as usize;
            i16::from(
                profile
                    .get(index / 8)
                    .is_some_and(|b| b & (1 << (index % 8)) != 0),
            )
        };
        Ok(Some(match (self, args) {
            (Self::CheckBit, [Short(i)]) if *i >= 0 => bit(*i),
            (Self::GetValue, [Short(hi), Short(lo)]) if *lo >= 0 && *hi >= *lo && hi - lo < 16 => {
                (*lo..=*hi).rev().fold(0, |value, i| (value << 1) | bit(i))
            }
            (Self::CheckMask, [reference, Short(offset), Short(len)]) => {
                let mask = util::read(*reference, cx.buffer, cx.arrays)?;
                let range = util::range(*offset, *len, mask.len())?;
                i16::from(
                    mask[range]
                        .iter()
                        .enumerate()
                        .all(|(i, &mask)| profile.get(i).copied().unwrap_or(0) & mask == mask),
                )
            }
            (Self::Copy, [Short(start), dst, Short(at), Short(len)]) if *start >= 0 => {
                let out = util::write(*dst, cx.buffer, cx.arrays)?;
                let range = util::range(*at, *len, out.len())?;
                let data = profile.get(*start as usize..).unwrap_or_default();
                let n = range.len().min(data.len());
                let output = &mut out[range.clone()];
                output[..n].copy_from_slice(&data[..n]);
                output[n..].fill(0);
                let end = range.end as i16;
                cx.record_mutation(util::mutation(*dst, range, false));
                end
            }
            (Self::CheckBit | Self::GetValue | Self::Copy, _) => {
                cx.raise_with_reason(ExceptionClass::Toolkit, 14);
                return Ok(None);
            }
            _ => return Err(util::UtilError::InvalidArguments),
        }))
    }
}
