//! JCSystem context, memory and transaction methods.
use super::*;

pub(super) fn invoke(token: u8, cx: &mut Execution<'_>, stack: &mut Vec<Value>) -> Exec<()> {
    let mut pop = || stack.pop().ok_or(FAULT);
    match token {
        3 => stack.push(if cx.pending_instance_aid.is_some() {
            Value::Null
        } else {
            Value::Aid(cx.environment.current)
        }),
        // Entry from the RE has no previous applet AID.
        6 => stack.push(
            cx.delegated
                .as_ref()
                .and_then(|c| c.previous)
                .map_or(Value::Null, Value::Aid),
        ),
        20 => {
            let id = match pop()? {
                Value::Aid(id) => Some(id),
                v @ Value::Object(_) => {
                    let name = aid::Name::resolve(cx, v).map_err(|_| FAULT)?;
                    cx.environment
                        .aids
                        .iter()
                        .position(|a| a == name.as_slice())
                }
                Value::Null => {
                    cx.raised = Some(ExceptionClass::NullPointer);
                    None
                }
                _ => return Err(FAULT),
            };
            let active = id.is_some_and(|id| {
                // isAppletActive requires successful registration, even in install().
                (id != cx.environment.current || cx.pending_instance_aid.is_none())
                    && (cx.environment.selected_applet == Some(id)
                        || cx.environment.other_channels.contains(&Some(id)))
            });
            stack.push(Value::Short(i16::from(active)));
        }
        11 => {
            let len = pop()?.short()?;
            let off = pop()?.short()?;
            let source = pop()?;
            let input = util::read(source, cx.buffer, cx.arrays).and_then(|bytes| {
                let span = util::range(off, len, bytes.len())?;
                Ok(&bytes[span])
            });
            match input {
                Ok(name) => {
                    let id = cx
                        .environment
                        .aids
                        .iter()
                        .position(|aid| aid == name)
                        .filter(|&i| {
                            i != cx.environment.current || cx.pending_instance_aid.is_none()
                        });
                    stack.push(id.map_or(Value::Null, Value::Aid));
                }
                Err(error) => error.raise(cx)?,
            }
        }
        token @ (24 | 25) => {
            let view =
                matches!(pop()?, Value::Array(id, _) if cx.arrays.get(id).ok_or(FAULT)?.read_only);
            if token == 25 && !view {
                cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
            } else {
                // Resource views have the single ATTR_READABLE_VIEW bit.
                stack.push(Value::Short(i16::from(view)));
            }
        }
        10 => {
            let lifetime = match pop()? {
                Value::Array(id, _) => cx.arrays.get(id).ok_or(FAULT)?.lifetime,
                Value::ForeignArray(id, _) => {
                    cx.library_references.get(id).ok_or(FAULT)?.lifetime()
                }
                Value::PrivateReference { lifetime, .. } => lifetime,
                Value::Buffer => Lifetime::Reset,
                Value::Short(_) | Value::Int(_) | Value::ReturnAddress(_) => {
                    return Err(FAULT);
                }
                // All other references, including a peer's Shareable, are objects or null.
                _ => Lifetime::Persistent,
            };
            stack.push(Value::Short(lifetime as i16));
        }
        21 => {
            let length = pop()?.short()?;
            let ty = pop()?.short()? as i8;
            if let Some(kind) = ArrayKind::from_framework_type(ty) {
                stack.extend(cx.allocate_array(kind, length, Lifetime::Reset, true));
            } else {
                cx.raise_with_reason(ExceptionClass::System, 1);
            }
        }
        token @ 0..=2 if cx.delegated.is_some() => {
            let active = cx
                .delegated
                .as_ref()
                .is_some_and(|call| call.budget.is_some());
            match (token, active) {
                (1, true) => cx.raise_with_reason(ExceptionClass::Transaction, 1),
                (0 | 2, false) => cx.raise_with_reason(ExceptionClass::Transaction, 2),
                (0, true) => cx.peer_transaction = Some(shareable::TransactionAction::Abort),
                (1, false) => cx.peer_transaction = Some(shareable::TransactionAction::Begin),
                (2, true) => cx.peer_transaction = Some(shareable::TransactionAction::Commit),
                _ => unreachable!(),
            }
        }
        0 | 2 if cx.transaction.is_none() => {
            cx.raise_with_reason(ExceptionClass::Transaction, 2);
        }
        0 => cx.abort_transaction()?,
        1 => cx.begin_transaction(),
        2 => cx.commit_transaction()?,
        token @ (16 | 22) => {
            let memory_type = pop()?.short()?;
            // Persistent helper objects share the byte budget but have
            // their own slots. Transient storage requires an array slot.
            let available = if memory_type != 0 && cx.application_array_count() >= MAX_ARRAYS {
                0
            } else {
                cx.available_data(if memory_type == 0 {
                    Lifetime::Persistent
                } else {
                    Lifetime::Reset
                })
            };
            if !(0..=2).contains(&memory_type) {
                cx.raise_with_reason(ExceptionClass::System, 1);
            } else if token == 16 {
                stack.push(Value::Short(available.min(i16::MAX as usize) as i16));
            } else {
                let offset = pop()?.short()?;
                match pop()? {
                    Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                    dest @ Value::Array(id, ArrayKind::Short) => {
                        let array = cx.arrays.get(id).ok_or(FAULT)?;
                        let start = usize::from(offset as u16);
                        let end = start + 2;
                        if array.read_only {
                            cx.raised = Some(ExceptionClass::Security);
                        } else if end > array.bytes.len() / 2 {
                            cx.raised = Some(ExceptionClass::ArrayBounds);
                        } else if cx.reserve_peer_elements(dest, start..end)? {
                            let array = &mut cx.arrays[id];
                            array.bytes[start * 2..end * 2]
                                .copy_from_slice(&(available as u32).to_be_bytes());
                            if array.lifetime == Lifetime::Persistent {
                                cx.dirty.set(true);
                            }
                        }
                    }
                    _ => return Err(FAULT),
                }
            }
        }
        // JCRE 3.0.5 §9.6 specifies the major/minor pair, without the patch number.
        9 => stack.push(Value::Short(0x0300)),
        17 => stack.push(Value::Short(1)),
        // Unreachable arrays are already collected on every applet exit.
        18 => (),
        19 => stack.push(Value::Short(i16::from(cx.assigned_channel))),
        // The API saturates both counts at Short.MAX_VALUE.
        5 => stack.push(Value::Short(i16::MAX)),
        8 => {
            let unused = cx
                .transaction
                .as_ref()
                .map(|tx| tx.unused_capacity)
                .or_else(|| cx.delegated.as_ref()?.budget)
                .unwrap_or(i16::MAX);
            stack.push(Value::Short(unused));
        }
        7 => stack.push(Value::Short(i16::from(
            cx.transaction.is_some() || cx.delegated.as_ref().is_some_and(|c| c.budget.is_some()),
        ))),

        _ => return Err(FAULT),
    }
    Ok(())
}
