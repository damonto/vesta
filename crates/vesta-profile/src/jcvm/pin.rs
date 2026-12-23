//! Java Card PIN objects and their transaction-independent presentation state.
use super::{util, ExceptionClass, Execution, FieldType, MethodType, Value};
use crate::{Error, Result};
use alloc::{vec, vec::Vec};
use subtle::ConstantTimeEq;
use util::UtilError;
use zeroize::Zeroizing;

pub(crate) const MAX_PINS: usize = 64;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) enum PinType {
    #[default]
    Legacy,
    Extended,
    Predecrement,
}

impl PinType {
    pub(crate) fn field_type(self) -> FieldType {
        match self {
            Self::Legacy => FieldType::OwnerPin,
            Self::Extended => FieldType::ExtendedPin,
            Self::Predecrement => FieldType::PredecrementPin,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct OwnerPin {
    pub(crate) kind: PinType,
    // A call on an already blocked PIN authorizes one comparison that must fail.
    presentation_allowed: Option<bool>,
    limit: u8,
    length: u8,
    remaining: u8,
    value: Zeroizing<Vec<u8>>,
    validated: bool,
}

#[derive(Clone)]
pub(super) struct Undo {
    validated: bool,
    limit: u8,
    length: u8,
    value: Zeroizing<Vec<u8>>,
    remaining: u8,
}

impl OwnerPin {
    pub(crate) fn clear_validation(&mut self) {
        self.validated = false;
        self.presentation_allowed = None;
    }

    pub(crate) fn session_state(&self) -> u8 {
        match self.presentation_allowed {
            Some(false) => 2,
            Some(true) => 3,
            None => u8::from(self.validated),
        }
    }

    pub(crate) fn restore_session_state(&mut self, state: u8, subclass: bool) -> Result<()> {
        match state {
            0 => self.clear_validation(),
            // A subclass may set its flag independently of the try count.
            1 if self.remaining > 0 || (subclass && self.kind == PinType::Legacy) => {
                self.validated = true;
            }
            2 if self.kind == PinType::Predecrement && self.remaining == 0 => {
                self.presentation_allowed = Some(false);
            }
            3 if self.kind == PinType::Predecrement => {
                self.presentation_allowed = Some(true);
            }
            _ => return Err(Error::Encoding),
        }
        Ok(())
    }

    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        match self.kind {
            PinType::Legacy => (),
            PinType::Extended => output.extend([0, 2]),
            PinType::Predecrement => output.extend([0, 3]),
        }
        output.extend([
            self.limit,
            self.value.len() as u8,
            self.remaining,
            self.length,
        ]);
        output.extend(&self.value[..usize::from(self.length)]);
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self> {
        let (kind, header) = match *input {
            [0, 2, rest @ ..] => (PinType::Extended, rest),
            [0, 3, rest @ ..] => (PinType::Predecrement, rest),
            rest => (PinType::Legacy, rest),
        };
        let (&[limit, maximum, remaining, len], rest) =
            header.split_first_chunk::<4>().ok_or(Error::Encoding)?;
        if !(1..=127).contains(&limit)
            || !(1..=127).contains(&maximum)
            || remaining > limit
            || len > maximum
        {
            return Err(Error::Encoding);
        }
        let (value, rest) = rest
            .split_at_checked(usize::from(len))
            .ok_or(Error::Encoding)?;
        *input = rest;
        Ok(Self {
            kind,
            presentation_allowed: None,
            limit,
            length: len,
            remaining,
            value: {
                let mut padded = Zeroizing::new(vec![0; usize::from(maximum)]);
                padded[..value.len()].copy_from_slice(value);
                padded
            },
            validated: false,
        })
    }

    pub(super) fn initialize(&mut self, limit: i8, maximum: i8) -> bool {
        if limit < 1 || maximum < 1 {
            return false;
        }
        *self = Self {
            kind: PinType::Legacy,
            presentation_allowed: None,
            limit: limit as u8,
            length: maximum as u8,
            remaining: limit as u8,
            value: Zeroizing::new(vec![0; maximum as usize]),
            validated: false,
        };
        true
    }

    pub(super) fn capacity(&self) -> usize {
        self.value.len()
    }

    pub(super) fn allocated_bytes(&self) -> usize {
        4 + self.capacity()
    }

    pub(super) fn journal_size(&self) -> usize {
        size_of::<Option<Undo>>() + self.value.len()
    }

    pub(super) fn restore(&mut self, undo: Undo) {
        self.limit = undo.limit;
        self.length = undo.length;
        self.value = undo.value;
        self.remaining = undo.remaining;
        if self.kind != PinType::Legacy {
            self.validated = undo.validated;
        }
    }
}

pub(super) fn build(cx: &mut Execution<'_>, limit: i8, maximum: i8, kind: i8) -> Option<Value> {
    if limit < 1 || maximum < 1 || !(1..=3).contains(&kind) {
        cx.raise_with_reason(ExceptionClass::Pin, 1);
        return None;
    }
    if cx.pins.len() == MAX_PINS || cx.remaining_heap_bytes() < 4 + maximum as usize {
        cx.raise_with_reason(ExceptionClass::System, 5);
        return None;
    }
    let id = cx.pins.len();
    let mut pin = OwnerPin::default();
    pin.initialize(limit, maximum);
    pin.kind = match kind {
        2 => PinType::Extended,
        3 => PinType::Predecrement,
        _ => PinType::Legacy,
    };
    cx.pins.push(pin);
    Some(Value::Pin(id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PinMethod {
    Check,
    Remaining,
    Validated,
    Reset,
    Unblock,
    Update,
    Limit,
    GetFlag,
    SetFlag,
    SetLimit,
    SetRemaining,
    Decrement,
}

impl PinMethod {
    pub(super) fn virtual_token(self) -> Option<u8> {
        Some(match self {
            Self::Check => 1,
            Self::Remaining => 2,
            Self::GetFlag => 3,
            Self::Validated => 4,
            Self::Reset => 5,
            Self::Unblock => 6,
            Self::SetFlag => 7,
            Self::Update => 8,
            _ => return None,
        })
    }

    pub(super) fn resolve(token: u8, interface: bool) -> Result<Self> {
        Ok(match (interface, token) {
            (true, 0) | (false, 1) => Self::Check,
            (true, 1) | (false, 2) => Self::Remaining,
            (true, 2) | (false, 4) => Self::Validated,
            (true, 3) | (false, 5) => Self::Reset,
            (false, 3) => Self::GetFlag,
            (false, 7) => Self::SetFlag,
            (false, 6) => Self::Unblock,
            (false, 8) => Self::Update,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn interface_method(class: u8, token: u8) -> Result<Self> {
        match (class, token) {
            (19 | 20, 4) => Ok(Self::Update),
            (19 | 20, 5) => Ok(Self::Limit),
            (19 | 20, 6) => Ok(Self::SetLimit),
            (19 | 20, 7) => Ok(Self::SetRemaining),
            (20, 8) => Ok(Self::Decrement),
            _ => Self::resolve(token, true),
        }
    }

    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::Check | Self::Update => &[Buffer, Short, Short],
            Self::SetFlag | Self::SetLimit | Self::SetRemaining => &[Short],
            _ => &[],
        }
    }

    pub(super) fn returns_short(self) -> bool {
        matches!(
            self,
            Self::Check
                | Self::GetFlag
                | Self::Validated
                | Self::Remaining
                | Self::Limit
                | Self::Decrement
        )
    }

    pub(super) fn dispatch(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
        dynamic: bool,
    ) -> super::Exec<Option<Value>> {
        let class = match args[0] {
            Value::Object(id) => cx.objects.get(id).and_then(|obj| obj.class),
            _ => None,
        };
        let target = |token| {
            class
                .zip(token)
                .and_then(|(class, token)| {
                    cx.processor.interfaces.platform_dispatch_slot(class, token)
                })
                .and_then(|key| cx.processor.interfaces.helper_virtuals.get(&key))
                .and_then(|&index| cx.internal_methods.get(index))
        };
        let implementation = target(self.virtual_token());
        let getter = target(Self::GetFlag.virtual_token());
        let setter = target(Self::SetFlag.virtual_token());
        let invoke = |cx: &mut Execution<'_>, method: &super::Program, args: &[Value]| {
            if cx.delegated.is_some() && !method.peer_callable {
                return Err(super::FAULT);
            }
            cx.invoke(method, args)
        };
        if let Some(method) = implementation.filter(|_| dynamic) {
            return invoke(cx, method, args);
        }
        if let Some(getter) = getter.filter(|_| matches!(self, Self::Validated | Self::Reset)) {
            let flag = invoke(cx, getter, &args[..1])?;
            if self == Self::Validated || cx.raised.is_some() || flag == Some(Value::Short(0)) {
                return Ok(if self == Self::Validated { flag } else { None });
            }
            // The override owns the validated state. A validated reset also
            // resets the try counter, independently of the native flag.
            return Self::Unblock.dispatch(cx, args, false);
        }
        let result = match self.invoke(cx, args) {
            Ok(result) => result,
            Err(e) => {
                e.raise(cx)?;
                None
            }
        };
        if let Some(setter) = setter {
            let flag = match self {
                Self::Check => Some(result.unwrap_or(Value::Short(0))),
                Self::Reset | Self::Unblock | Self::Update if cx.raised.is_none() => {
                    Some(Value::Short(0))
                }
                _ => None,
            };
            if let Some(flag) = flag {
                // A bounds/null failure still clears the flag before check
                // propagates the array exception to the Java caller.
                let pending = cx.raised.take();
                invoke(cx, setter, &[args[0], flag])?;
                if cx.raised.is_none() {
                    cx.raised = pending;
                }
            }
        }
        Ok(result)
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<Option<Value>, UtilError> {
        let Some((&receiver, rest)) = args.split_first() else {
            return Err(UtilError::InvalidArguments);
        };
        let id = match receiver {
            Value::Null => return Err(UtilError::Raised(ExceptionClass::NullPointer)),
            Value::Pin(id) => id,
            Value::Object(id) => {
                let object = cx.objects.get(id).ok_or(UtilError::InvalidArguments)?;
                let slot = object
                    .class
                    .and_then(|c| cx.processor.interfaces.owner_pin_slots.get(&c))
                    .ok_or(UtilError::InvalidArguments)?;
                usize::try_from(object.fields[*slot].get() - 1)
                    .map_err(|_| UtilError::InvalidArguments)?
            }
            _ => return Err(UtilError::InvalidArguments),
        };
        let pin = cx.pins.get_mut(id).ok_or(UtilError::InvalidArguments)?;
        let argument = |rest: &[Value]| {
            let [array, Value::Short(offset), Value::Short(len)] = rest else {
                return Err(UtilError::InvalidArguments);
            };
            let bytes = util::read(*array, cx.buffer, cx.arrays)?;
            Ok(&bytes[util::range(*offset, i16::from(*len as i8), bytes.len())?])
        };
        match self {
            Self::Limit => return Ok(Some(Value::Short(i16::from(pin.limit)))),
            Self::SetLimit | Self::SetRemaining => {
                let [Value::Short(argument)] = rest else {
                    return Err(UtilError::InvalidArguments);
                };
                let count = *argument as i8;
                if count < 0
                    || (self == Self::SetLimit && count == 0)
                    || (self == Self::SetRemaining && count as u8 > pin.limit)
                {
                    cx.raise_with_reason(ExceptionClass::Pin, 1);
                    return Ok(None);
                }
                journal(
                    pin,
                    cx.transaction.as_mut().and_then(|tx| tx.pins.get_mut(id)),
                );
                if self == Self::SetLimit {
                    pin.limit = count as u8;
                }
                pin.remaining = count as u8;
                pin.clear_validation();
                cx.dirty.set(true);
                return Ok(None);
            }
            Self::Decrement => {
                pin.presentation_allowed = Some(pin.remaining != 0);
                pin.validated = false;
                pin.remaining = pin.remaining.saturating_sub(1);
            }
            Self::Remaining => return Ok(Some(Value::Short(i16::from(pin.remaining)))),
            Self::GetFlag | Self::Validated => {
                return Ok(Some(Value::Short(i16::from(pin.validated))))
            }
            Self::SetFlag => {
                let [Value::Short(value)] = rest else {
                    return Err(UtilError::InvalidArguments);
                };
                pin.validated = *value != 0;
                return Ok(None);
            }
            Self::Update => {
                if matches!(rest, [_, _, Value::Short(len)] if (*len as i8) > pin.value.len() as i8)
                {
                    cx.raise_with_reason(ExceptionClass::Pin, 1);
                    return Ok(None);
                }
                let value = argument(rest)?;
                journal(
                    pin,
                    cx.transaction.as_mut().and_then(|tx| tx.pins.get_mut(id)),
                );
                pin.presentation_allowed = None;
                pin.length = value.len() as u8;
                pin.value.fill(0);
                pin.value[..value.len()].copy_from_slice(value);
                pin.remaining = pin.limit;
                pin.validated = false;
                cx.dirty.set(true);
                return Ok(None);
            }
            Self::Reset if !pin.validated => {
                pin.presentation_allowed = None;
                return Ok(None);
            }
            Self::Reset | Self::Unblock => {
                pin.clear_validation();
                pin.remaining = pin.limit;
            }
            Self::Check => {
                let enabled = if pin.kind == PinType::Predecrement {
                    let Some(allowed) = pin.presentation_allowed.take() else {
                        cx.raise_with_reason(ExceptionClass::Pin, 2);
                        return Ok(None);
                    };
                    allowed
                } else {
                    let enabled = pin.remaining != 0;
                    pin.remaining = pin.remaining.saturating_sub(1);
                    enabled
                };
                pin.validated = false;
                // Bounds and null exceptions are also failed presentations.
                match argument(rest) {
                    Ok(bytes) => {
                        // Always compare the configured maximum; variable-length slice
                        // equality would disclose the stored PIN length on a mismatch.
                        let mut candidate = Zeroizing::new([0u8; i8::MAX as usize]);
                        candidate[..bytes.len()].copy_from_slice(bytes);
                        let same = candidate[..pin.value.len()].ct_eq(&pin.value)
                            & pin.length.ct_eq(&(bytes.len() as u8));
                        if bool::from(same) && enabled {
                            pin.remaining = pin.limit;
                            pin.validated = true;
                        }
                    }
                    Err(UtilError::Raised(class)) => cx.raised = Some(class),
                    Err(e) => return Err(e),
                }
            }
        }
        // PIN presentations and administrative resets write through the journal.
        if let Some(tx) = &mut cx.transaction {
            if let Some(slot) = tx.pins.get_mut(id) {
                if let Some(old) = slot {
                    old.remaining = pin.remaining.min(old.limit);
                    old.validated = pin.validated;
                }
                tx.dirty = true;
            }
        }
        cx.dirty.set(true);
        Ok(match self {
            Self::Check => Some(Value::Short(i16::from(pin.validated))),
            Self::Decrement => Some(Value::Short(i16::from(pin.remaining))),
            _ => None,
        })
    }
}

fn journal(pin: &OwnerPin, slot: Option<&mut Option<Undo>>) {
    if let Some(slot) = slot {
        slot.get_or_insert_with(|| Undo {
            validated: pin.validated,
            length: pin.length,
            value: pin.value.clone(),
            limit: pin.limit,
            remaining: pin.remaining,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Entry, Program};
    use super::*;

    #[test]
    fn blocked_owner_pin_validation_can_be_restored_only_for_a_subclass() {
        let mut pin = OwnerPin::decode(&mut &[3, 4, 0, 0][..]).unwrap();
        assert_eq!(pin.restore_session_state(1, false), Err(Error::Encoding));
        pin.restore_session_state(1, true).unwrap();
        assert_eq!(pin.session_state(), 1);
        pin.restore_session_state(0, false).unwrap();
        assert_eq!(pin.session_state(), 0);
    }

    #[test]
    fn owner_pinx_administration_restores_validation_on_abort() {
        use super::super::InstanceFields;

        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let mut buffer = [4, 9];
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            objects: &mut Vec::new(),
            engines: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut cx = program.instance_execution(heap, &dirty, Default::default(), &mut buffer, 0);
        let pin = build(&mut cx, 3, 1, 2).unwrap();
        let input = [pin, Value::Buffer, Value::Short(0), Value::Short(1)];
        PinMethod::Update.invoke(&mut cx, &input).unwrap();
        for administrative in [
            PinMethod::SetLimit,
            PinMethod::SetRemaining,
            PinMethod::Update,
        ] {
            for present_again in [false, true] {
                assert!(matches!(
                    PinMethod::Check.invoke(&mut cx, &input),
                    Ok(Some(Value::Short(1)))
                ));
                cx.begin_transaction();
                if administrative == PinMethod::Update {
                    administrative.invoke(&mut cx, &input).unwrap();
                } else {
                    administrative
                        .invoke(&mut cx, &[pin, Value::Short(2)])
                        .unwrap();
                }
                assert!(matches!(
                    PinMethod::Validated.invoke(&mut cx, &[pin]),
                    Ok(Some(Value::Short(0)))
                ));
                if present_again {
                    let mismatch = [pin, Value::Buffer, Value::Short(1), Value::Short(1)];
                    assert!(matches!(
                        PinMethod::Check.invoke(&mut cx, &mismatch),
                        Ok(Some(Value::Short(0)))
                    ));
                }
                cx.abort_transaction().unwrap();
                let restored = PinMethod::Validated.invoke(&mut cx, &[pin]).unwrap();
                assert!(restored == Some(Value::Short(i16::from(!present_again))));
            }
        }
    }

    #[test]
    fn failed_check_after_transactional_update_survives_abort() {
        let pool = [
            [1, 0x80, 9, 0],
            [6, 0x80, 9, 0],  // OwnerPIN class and constructor
            [3, 0x80, 10, 1], // APDU.getBuffer
            [3, 0x80, 9, 8],
            [3, 0x80, 9, 1], // OwnerPIN.update, check
            [6, 0x80, 8, 1],
            [6, 0x80, 8, 0], // JCSystem.beginTransaction, abortTransaction
            [3, 0x80, 9, 2],
            [6, 0x80, 7, 1], // remaining tries, ISOException.throwIt
        ];
        let mut method = vec![4, 0x21, 0x8f, 0, 0, 0x3d, 6, 4, 0x8c, 0, 1, 0x2d];
        let call = |method: &mut Vec<u8>, which, offset| {
            // PIN in local 2, APDU buffer, byte offset, length 1.
            method.extend([0x1a, 0x19, 0x8b, 0, 2, 0x10, offset, 4, 0x8b, 0, which]);
        };
        call(&mut method, 3, 0); // store the first APDU byte
        method.extend([0x8d, 0, 5]);
        call(&mut method, 3, 1); // temporarily store its second byte
        call(&mut method, 4, 0); // fail against the temporary value
        method.extend([0x3b, 0x8d, 0, 6]); // discard boolean and abort
        let run = |code: &[u8]| {
            Program::link(Entry::Process, code, &pool, 0x80, 0, 0)
                .unwrap()
                .run(&[0x80, 0x33, 0, 0], false, &[], &false.into())
        };
        let mut count = method.clone();
        count.extend([0x1a, 0x8b, 0, 7, 0x8d, 0, 8]);
        assert_eq!(run(&count), Err(2));
        call(&mut method, 4, 0); // the old value must match again
        method.extend([0x8d, 0, 8]);
        assert_eq!(run(&method), Err(1));
    }

    #[test]
    fn only_initialized_pin_references_can_invoke_the_framework() {
        let pool = [
            [1, 0x80, 9, 0], // OwnerPIN
            [6, 0x80, 9, 0], // OwnerPIN.<init>
            [1, 0x80, 1, 0], // PIN
            [6, 0x80, 7, 1], // ISOException.throwIt
        ];
        let link = |ops: &[u8]| {
            let mut method = vec![4, 0x20];
            method.extend_from_slice(ops);
            Program::link(Entry::Process, &method, &pool, 0x80, 0, 0)
        };
        // new; dup; sconst_3; sconst_4; invokespecial; invokeinterface
        // PIN.getTriesRemaining; report the returned byte as an ISO status.
        let mut code = [
            0x8f, 0, 0, 0x3d, 6, 7, 0x8c, 0, 1, 0x8e, 1, 0, 2, 1, 0x8d, 0, 3,
        ];
        let program = link(&code).unwrap();
        assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(3));
        code[10] = 2; // wrong invokeinterface argument count
        assert!(matches!(link(&code), Err(Error::Encoding)));
        // Invoking an interface on an uninitialized allocation must fail verification.
        assert!(matches!(
            link(&[0x8f, 0, 0, 0x8e, 1, 0, 2, 1, 0x3b, 0x7a]),
            Err(Error::Encoding)
        ));
        // An initialized APDU cannot be passed as the OwnerPIN constructor receiver.
        assert!(matches!(
            link(&[0x19, 6, 7, 0x8c, 0, 1, 0x7a]),
            Err(Error::Encoding)
        ));
    }
}
