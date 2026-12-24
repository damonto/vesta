//! Common Service Format helpers for the current APDU.
use super::{
    Error, ExceptionClass, Exec, Execution, InterfaceTable, MethodType, Op, Outgoing, Program,
    Shared, Value, FAULT,
};

impl Program {
    /// The three unoverridden Service callbacks have the same signature and
    /// return false. Use ordinary interface dispatch, including in Dispatcher.
    pub(crate) fn default_service_callback(interfaces: Shared<InterfaceTable>) -> Self {
        Self {
            interfaces,
            handlers: Default::default(),
            internal_methods: Default::default(),
            arguments: 2,
            ops: alloc::vec![Op::Push(0), Op::Return(Some(MethodType::Short))],
            peer_callable: false,
            switches: Default::default(),
            locals: 2,
            stack: 1,
        }
    }
}

pub(super) fn output_length(cx: &Execution<'_>) -> i16 {
    if cx.buffer[4] == 0 && cx.csf_length_256 {
        256
    } else {
        i16::from(cx.buffer[4])
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Method {
    Construct,
    Callback,
    Receive,
    SetProcessed,
    IsProcessed,
    SetLength,
    GetLength,
    SetStatus,
    GetStatus,
    Fail,
    Succeed,
    SucceedWithStatus,
    Header(usize),
    Selecting,
}

impl Method {
    pub(super) fn resolve(token: u8) -> Result<Self, Error> {
        Ok(match token {
            1..=3 => Self::Callback,
            4 => Self::Receive,
            5 => Self::SetProcessed,
            6 => Self::IsProcessed,
            7 => Self::SetLength,
            8 => Self::GetLength,
            9 => Self::SetStatus,
            10 => Self::GetStatus,
            11 => Self::Fail,
            12 => Self::Succeed,
            13 => Self::SucceedWithStatus,
            14..=17 => Self::Header(usize::from(token - 14)),
            18 => Self::Selecting,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn arity(self) -> usize {
        match self {
            Self::Construct | Self::Selecting => 0,
            Self::SetLength | Self::SetStatus | Self::Fail | Self::SucceedWithStatus => 2,
            _ => 1,
        }
    }

    pub(super) fn returns_value(self) -> bool {
        !matches!(
            self,
            Self::Construct | Self::SetProcessed | Self::SetLength | Self::SetStatus
        )
    }

    pub(super) fn invoke(self, cx: &mut Execution<'_>, args: &[Value]) -> Exec<Option<i16>> {
        let processed = !matches!(cx.output, Outgoing::Idle);
        let input_ready = !processed && cx.received.is_none_or(|n| n == cx.incoming.len());
        let argument = || args.get(1).ok_or(FAULT)?.short();
        let value = match self {
            Self::Construct => return Ok(None),
            Self::Callback => 0,
            Self::Selecting => i16::from(cx.selecting),
            _ if args.first() != Some(&Value::Apdu) => {
                cx.raised = Some(ExceptionClass::NullPointer);
                return Ok(None);
            }
            Self::Receive | Self::Header(2 | 3) if !input_ready => {
                cx.raise_with_reason(ExceptionClass::Service, 4);
                return Ok(None);
            }
            Self::GetLength | Self::GetStatus if !processed => {
                cx.raise_with_reason(ExceptionClass::Service, 5);
                return Ok(None);
            }
            Self::GetLength
            | Self::GetStatus
            | Self::SetProcessed
            | Self::Fail
            | Self::Succeed
            | Self::SucceedWithStatus
                if matches!(cx.output, Outgoing::Interrupted(_)) =>
            {
                cx.raise_with_reason(ExceptionClass::Service, 5);
                return Ok(None);
            }
            Self::Receive => {
                if cx.incoming.len() > 255 || cx.incoming.len() + 5 > cx.buffer.len() {
                    cx.raise_with_reason(ExceptionClass::Service, 3);
                    return Ok(None);
                }
                if cx.received.is_none() {
                    cx.receive(5);
                }
                cx.incoming.len() as i16
            }
            Self::Header(offset) => i16::from(cx.buffer[offset] as i8),
            Self::IsProcessed => i16::from(processed),
            Self::GetLength => output_length(cx),
            Self::GetStatus => i16::from_be_bytes([cx.buffer[2], cx.buffer[3]]),
            Self::SetLength => {
                let length = argument()?;
                if !(0..=256).contains(&length) || length as usize + 5 > cx.buffer.len() {
                    cx.raise_with_reason(ExceptionClass::Service, 1);
                } else {
                    cx.buffer[4] = length as u8;
                    cx.csf_length_256 = length == 256;
                }
                return Ok(None);
            }
            Self::SetStatus => {
                cx.buffer[2..4].copy_from_slice(&argument()?.to_be_bytes());
                return Ok(None);
            }
            Self::Succeed | Self::Fail | Self::SucceedWithStatus | Self::SetProcessed => {
                if !processed {
                    cx.output.start().map_err(|_| FAULT)?;
                }
                if self == Self::SetProcessed {
                    return Ok(None);
                }
                let sw = if self == Self::Succeed {
                    0x9000
                } else {
                    argument()? as u16
                };
                cx.buffer[2..4].copy_from_slice(&sw.to_be_bytes());
                if self == Self::Fail {
                    cx.buffer[4] = 0;
                    cx.csf_length_256 = false;
                }
                1
            }
        };
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcvm::InstanceFields;
    use alloc::vec::Vec;

    #[test]
    fn error_states_reject_output_access_and_preserve_status_and_length() {
        let program = Program::default_service_callback(Default::default());
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let header = [0x80, 0x42, 0x62, 0x81, 0x03];
        let mut buffer = header;
        let mut cx = program.instance_execution(heap, &dirty, Default::default(), &mut buffer, 0);
        for state in [-1, -4] {
            cx.output = Outgoing::Interrupted(state);
            assert_eq!(
                Method::IsProcessed.invoke(&mut cx, &[Value::Apdu]),
                Ok(Some(1))
            );
            for method in [
                Method::SetProcessed,
                Method::GetLength,
                Method::GetStatus,
                Method::Fail,
                Method::Succeed,
                Method::SucceedWithStatus,
            ] {
                let args = [Value::Apdu, Value::Short(0x1234)];
                assert_eq!(method.invoke(&mut cx, &args[..method.arity()]), Ok(None));
                assert_eq!(cx.raised.take(), Some(ExceptionClass::Service));
                assert_eq!(cx.reasons[ExceptionClass::Service as usize], 5);
                assert_eq!(cx.buffer, &header);
            }
        }
    }
}
