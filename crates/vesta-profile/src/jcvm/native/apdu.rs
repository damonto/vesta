//! APDU instance methods and transport state.
use super::*;

pub(super) fn invoke(token: u8, cx: &mut Execution<'_>, stack: &mut Vec<Value>) -> Exec<()> {
    let mut pop = || stack.pop().ok_or(FAULT);
    match token {
        2 => {
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            stack.push(Value::Short(match cx.environment.transport {
                ApduTransport::T0 => 0,
                ApduTransport::T1 { nad, .. } => i16::from(nad as i8),
            }));
        }
        1 => {
            if !matches!(pop()?, Value::Apdu) {
                return Err(FAULT);
            }
            stack.push(Value::Buffer);
        }
        // After an interrupted T=0 transfer the APDU is in an error state.
        // RE 9.4.1.3 gives sendBytes and sendBytesLong their own reason.
        token @ 3..=10 if matches!(cx.output, Outgoing::Interrupted(_)) => {
            cx.apdu_error(if matches!(token, 4 | 5) {
                ApduError::IllegalUse
            } else {
                ApduError::IoError
            });
        }
        3 => {
            let offset = pop()?.short()?;
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            if cx.received.is_none() || !matches!(cx.output, Outgoing::Idle) {
                cx.apdu_error(ApduError::IllegalUse);
            } else if !(0..=cx.buffer.len() as i16 - cx.environment.transport.in_block_size())
                .contains(&offset)
            {
                cx.apdu_error(ApduError::BufferBounds);
            } else {
                stack.push(Value::Short(cx.receive(offset as usize)));
            }
        }
        11 => {
            if !matches!(pop()?, Value::Apdu) {
                return Err(FAULT);
            }
            let state = match &cx.output {
                Outgoing::Idle if cx.received.is_some_and(|n| n < cx.incoming.len()) => 1,
                Outgoing::Idle if cx.received.is_some() => 2,
                Outgoing::Idle => 0,
                Outgoing::Interrupted(state) => *state,
                Outgoing::Started => 3,
                Outgoing::Sending {
                    send_called: false, ..
                } => 4,
                Outgoing::Sending { .. } => 5,
                Outgoing::Complete(_) | Outgoing::CombinedSend(_) => 6,
            };
            stack.push(Value::Short(state));
        }
        6 => {
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            if !matches!(cx.output, Outgoing::Idle) || cx.received.is_some() {
                cx.apdu_error(ApduError::IllegalUse);
            } else {
                stack.push(Value::Short(cx.receive(cx.cdata_offset)));
            }
        }
        token @ (12..=14 | 17) => {
            if !matches!(pop()?, Value::Apdu) {
                return Err(FAULT);
            }
            let method = match token {
                12 => util::ClaMethod::Chaining,
                13 => util::ClaMethod::SecureMessaging,
                14 => util::ClaMethod::Interindustry,
                17 => util::ClaMethod::Valid,
                _ => unreachable!(),
            };
            stack.push(Value::Short(i16::from(method.inspect(cx.command_cla))));
        }
        token @ (15 | 16) => {
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            if cx.received.is_some() && matches!(cx.output, Outgoing::Idle) {
                stack.push(Value::Short(if token == 15 {
                    cx.incoming.len() as i16
                } else {
                    cx.cdata_offset as i16
                }));
            } else {
                cx.apdu_error(ApduError::IllegalUse);
            }
        }
        token @ (7 | 10) => {
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            match cx.output.start() {
                Ok(()) => {
                    cx.no_chaining = token == 10;
                    let ne = if cx.no_chaining && cx.environment.transport == ApduTransport::T0 {
                        cx.expected.min(256)
                    } else {
                        cx.expected
                    };
                    stack.push(Value::Short(ne));
                }
                Err(reason) => cx.apdu_error(reason),
            }
        }
        9 => {
            let len = pop()?.short()?;
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            let maximum = if cx.no_chaining {
                cx.environment.transport.out_block_size() - 2
            } else if cx.environment.extended_length {
                i16::MAX
            } else {
                256
            };
            if let Err(reason) = cx.output.length(len, maximum) {
                cx.apdu_error(reason);
            }
        }
        token @ (4 | 5 | 8) => {
            let count = pop()?.short()?;
            let off = pop()?.short()?;
            let source = if token == 5 { pop()? } else { Value::Buffer };
            if pop()? != Value::Apdu {
                return Err(FAULT);
            }
            match source {
                Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                Value::Buffer | Value::Array(_, ArrayKind::Byte) => {
                    let bytes = match source {
                        Value::Array(id, ArrayKind::Byte) => {
                            cx.arrays.get(id).ok_or(FAULT)?.bytes.as_slice()
                        }
                        _ => &*cx.buffer,
                    };
                    let result = if token == 8 {
                        cx.output.send_all(
                            bytes,
                            off,
                            count,
                            if cx.environment.extended_length {
                                i16::MAX
                            } else {
                                256
                            },
                        )
                    } else {
                        cx.output.send(bytes, off, count)
                    };
                    match result {
                        Err(ApduError::BufferBounds) if token == 5 => {
                            cx.raised = Some(ExceptionClass::ArrayBounds)
                        }
                        Err(reason) => cx.apdu_error(reason),
                        Ok(()) => cx.check_t0_send(),
                    }
                }
                _ => return Err(FAULT),
            }
        }

        _ => return Err(FAULT),
    }
    Ok(())
}
