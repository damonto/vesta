//! ETSI TS 102 241 Annex A, uicc.suspendresume.
use super::{
    util, AppletEnvironment, Error, ExceptionClass, Exec, Execution, InstanceFields, MethodType,
    Program, Value, FAULT,
};
use crate::apdu::SUSPENSION_UNITS;

#[derive(Clone, Copy)]
pub(crate) enum Callback {
    Request([u8; 4]),
    Operation([u8; 2]),
    Resume,
}

impl Program {
    pub(crate) fn suspension_callback(
        &self,
        methods: &[usize; 3],
        callback: Callback,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<Option<i16>> {
        // §10.2.4. A fresh lifecycle entry leaves all four CAT handlers unavailable.
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        let (token, parameters): (_, &[u8]) = match &callback {
            Callback::Request(interval) => (0, interval),
            Callback::Operation(maximum) => (1, maximum),
            Callback::Resume => (2, &[]),
        };
        let mut args = [Value::This; 5];
        for (slot, &byte) in args[1..].iter_mut().zip(parameters) {
            *slot = Value::Short(i16::from(byte));
        }
        let result =
            self.internal_methods[methods[token]].execute(&mut cx, &args[..=parameters.len()]);
        match (callback, cx.finish(result)?) {
            (Callback::Request(_), Some(Value::Short(limit))) => Ok(Some(limit)),
            (Callback::Operation(_) | Callback::Resume, None) => Ok(None),
            _ => Err(FAULT),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Method {
    Compare,
    ToSeconds,
    FromSeconds,
}

fn seconds(unit: i16, count: i16) -> Option<i64> {
    let scale = SUSPENSION_UNITS.get(usize::try_from(unit).ok()?)?;
    Some(i64::from(*scale) * i64::from(count))
}

// SuspendUtil.secondsToTime specifies the transitions between units.
// Within each range choose the nearest count, rounding half units up.
fn encoded(seconds: u32) -> Option<i16> {
    let unit = match seconds {
        0..=277 => 0,
        278..=16_650 => 1,
        16_651..=934_200 => 2,
        934_201..=22_248_000 => 3,
        22_248_001..=221_183_999 => 4,
        _ => return None,
    };
    let scale = SUSPENSION_UNITS[unit];
    let count = ((seconds + scale / 2) / scale).min(255);
    Some(i16::from_be_bytes([unit as u8, count as u8]))
}

impl Method {
    pub(super) fn resolve(token: u8) -> Result<Self, Error> {
        match token {
            0 => Ok(Self::Compare),
            1 => Ok(Self::ToSeconds),
            2 => Ok(Self::FromSeconds),
            _ => Err(Error::Unsupported),
        }
    }

    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::Compare => &[Short; 5],
            Self::ToSeconds => &[Short, Short, Buffer, Short],
            Self::FromSeconds => &[Buffer, Short, Short],
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<i16>, util::UtilError> {
        use Value::Short as S;
        let exception = |cx: &mut Execution<'_>, reason| {
            cx.raise_with_reason(ExceptionClass::Suspend, reason);
            Ok(None)
        };
        match (self, args) {
            (Self::Compare, &[S(u1), S(c1), S(op), S(u2), S(c2)]) => {
                let (Some(a), Some(b)) = (seconds(u1, c1), seconds(u2, c2)) else {
                    return exception(cx, 1);
                };
                Ok(Some(i16::from(match op {
                    1 => a == b,
                    2 => a < b,
                    3 => a > b,
                    4 => a != b,
                    _ => return exception(cx, 2),
                })))
            }
            (Self::ToSeconds, &[S(unit), S(count), dst, S(offset)]) => {
                let Some(value) = seconds(unit, count) else {
                    return exception(cx, 1);
                };
                let Ok(value) = u32::try_from(value) else {
                    return exception(cx, 3);
                };
                let leading = (value.leading_zeros() / 8).min(3) as usize;
                let length = util::store_bytes(cx, dst, offset, &value.to_be_bytes()[leading..])?;
                Ok(length.map(|n| offset + n))
            }
            (Self::FromSeconds, &[src, S(offset), S(length)]) => {
                let input = util::read(src, cx.buffer, cx.arrays)?;
                let range = util::range(offset, length, input.len())?;
                if !(1..=4).contains(&length) {
                    return Err(util::UtilError::Raised(ExceptionClass::ArrayBounds));
                }
                let mut bytes = [0; 4];
                bytes[4 - range.len()..].copy_from_slice(&input[range]);
                match encoded(u32::from_be_bytes(bytes)) {
                    Some(time) => Ok(Some(time)),
                    None => exception(cx, 3),
                }
            }
            _ => Err(util::UtilError::InvalidArguments),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_to_time_obeys_annex_a_unit_boundaries() {
        for (seconds, time) in [
            (0, 0),
            (255, 255),
            (277, 255),
            (278, 0x105),
            (16_650, 0x1ff),
            (16_651, 0x205),
            (934_200, 0x2ff),
            (934_201, 0x30b),
            (22_248_000, 0x3ff),
            (22_248_001, 0x41a),
            (221_183_999, 0x4ff),
        ] {
            assert_eq!(encoded(seconds), Some(time), "{seconds}");
        }
        assert_eq!(encoded(221_184_000), None);
        assert_eq!(encoded(u32::MAX), None);
    }
}
