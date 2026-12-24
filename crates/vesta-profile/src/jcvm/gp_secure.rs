//! GlobalPlatform Card API SecureChannel. The VM never owns the session keys.
use super::{util, ExceptionClass, Execution, MethodType, Value};
use crate::{Error, GpChannelOperation as Operation};

// Discriminants match the interface method tokens in globalplatform.exp.
#[repr(u8)]
#[derive(Clone, Copy)]
pub(super) enum Method {
    Process,
    Wrap,
    Unwrap,
    Decrypt,
    Encrypt,
    Reset,
    Level,
}

impl Method {
    pub(super) fn resolve(token: u8) -> crate::Result<Self> {
        Ok(match token {
            0 => Self::Process,
            1 => Self::Wrap,
            2 => Self::Unwrap,
            3 => Self::Decrypt,
            4 => Self::Encrypt,
            5 => Self::Reset,
            6 => Self::Level,
            _ => return Err(Error::Unsupported),
        })
    }
    pub(super) fn args(self) -> &'static [MethodType] {
        use MethodType::*;
        match self {
            Self::Process => &[Apdu],
            Self::Wrap | Self::Unwrap | Self::Encrypt | Self::Decrypt => &[Buffer, Short, Short],
            Self::Reset | Self::Level => &[],
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<i16>, util::UtilError> {
        use util::UtilError::InvalidArguments;
        let Some((&Value::GpSecureChannel(owner), args)) = args.split_first() else {
            return Err(InvalidArguments);
        };
        let env = cx.environment;
        let app = env.aids.get(env.current).ok_or(InvalidArguments)?;
        let domain = env.gp_domain;
        if owner != env.current {
            return Err(util::UtilError::Raised(ExceptionClass::Security));
        }
        let (op, input, dest, off) = match (self, args) {
            (Self::Level, []) => (Operation::Level, &[][..], Value::Null, 0),
            (Self::Reset, []) => (Operation::Reset, &[][..], Value::Null, 0),
            (Self::Process, [Value::Null]) => {
                return Err(util::UtilError::Raised(ExceptionClass::NullPointer))
            }
            (Self::Process, [Value::Apdu]) => {
                let header: [u8; 4] = cx
                    .buffer
                    .get(..4)
                    .ok_or(InvalidArguments)?
                    .try_into()
                    .map_err(|_| InvalidArguments)?;
                (
                    Operation::Process {
                        header,
                        le: cx.command_le,
                        extended: cx.cdata_offset == 7,
                        transport: env.transport,
                    },
                    cx.incoming,
                    Value::Buffer,
                    5,
                )
            }
            (method, [target, Value::Short(off), Value::Short(len)]) => {
                let data = util::write(*target, cx.buffer, cx.arrays)?;
                let input = &data[util::range(*off, *len, data.len())?];
                let op = match method {
                    Self::Wrap => Operation::Wrap,
                    Self::Unwrap => Operation::Unwrap,
                    Self::Encrypt => Operation::Encrypt,
                    Self::Decrypt => Operation::Decrypt,
                    _ => return Err(InvalidArguments),
                };
                (op, input, *target, *off)
            }
            _ => return Err(InvalidArguments),
        };
        let reply = if let Some(service) = env.gp_channel {
            service.exchange(domain, app, op, input)
        } else {
            match op {
                Operation::Level => Ok(alloc::vec![0]),
                Operation::Reset => Ok(alloc::vec::Vec::new()),
                Operation::Unwrap => Ok(input.to_vec()),
                Operation::Wrap if input.len() >= 2 => Ok(input[..input.len() - 2].to_vec()),
                Operation::Wrap => Err(0x6700),
                Operation::Process {
                    header: [cla, _, _, _],
                    ..
                } if cla & 0x80 == 0 => Err(0x6e00),
                Operation::Process {
                    header: [_, ins, _, _],
                    ..
                } if !matches!(ins, 0x50 | 0x82 | 0x78 | 0x7a) => Err(0x6d00),
                _ => Err(0x6985),
            }
        };
        let bytes = match reply {
            Ok(v) => v,
            Err(sw) => {
                cx.raise_with_reason(ExceptionClass::Iso, sw);
                return Ok(None);
            }
        };
        if matches!(self, Self::Level) {
            return Ok(Some(i16::from(
                *bytes.first().ok_or(InvalidArguments)? as i8
            )));
        }
        if matches!(self, Self::Reset) {
            return Ok(None);
        }
        let Some(count) = util::store_bytes(cx, dest, off, &bytes)? else {
            return Ok(None);
        };
        if matches!(self, Self::Process) {
            cx.received = Some(cx.incoming.len());
            if matches!(
                op,
                Operation::Process {
                    header: [_, 0xca | 0xc0, _, _],
                    ..
                }
            ) {
                let remaining = env.gp_channel.map_or(0, |s| s.remaining_response(app));
                if remaining != 0 {
                    cx.raise_with_reason(
                        ExceptionClass::Iso,
                        0x6100 | u16::from(u8::try_from(remaining).unwrap_or(0)),
                    );
                    return Ok(None);
                }
            }
        }
        Ok(Some(count))
    }
}
