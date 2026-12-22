//! Java Card service dispatch. Persistent arrays retain the registration order
//! and participate in the same transactions and heap traversal as applet fields.
use super::{
    Allocation, ArrayKind, Error, ExceptionClass, Exec, Execution, HeapArray, HeapObject,
    InterfaceTable, Lifetime, Outgoing, Value, FAULT,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    Construct,
    Add,
    Remove,
    Dispatch,
    Process,
}

impl Method {
    pub(super) fn from_token(token: u8) -> Result<Self, Error> {
        match token {
            1 => Ok(Self::Add),
            2 => Ok(Self::Remove),
            3 => Ok(Self::Dispatch),
            4 => Ok(Self::Process),
            _ => Err(Error::Unsupported),
        }
    }

    pub(super) fn arity(self) -> usize {
        match self {
            Self::Construct | Self::Process => 1,
            _ => 2,
        }
    }

    pub(super) fn invoke(
        self,
        owner: u16,
        args: &[Value],
        cx: &mut Execution<'_>,
    ) -> Exec<Option<Value>> {
        let [Value::Object(id), args @ ..] = args else {
            return Err(FAULT);
        };
        if let (Self::Construct, [Value::Short(capacity)]) = (self, args) {
            if *capacity < 0 {
                cx.raise_with_reason(ExceptionClass::Service, 1);
            } else {
                Registry::initialize(cx, *id, *capacity)?;
            }
            return Ok(None);
        }

        let registry =
            Registry::from_object(cx.objects.get(*id).ok_or(FAULT)?, cx.arrays).ok_or(FAULT)?;
        let phase = match args {
            [_, Value::Short(phase @ 1..=3)] => *phase as u8,
            [_] if self == Self::Process => 1,
            _ => {
                cx.raise_with_reason(ExceptionClass::Service, 1);
                return Ok(None);
            }
        };
        match self {
            Self::Construct => Err(FAULT),
            Self::Add | Self::Remove => {
                registry.update(cx, args[0], phase, self == Self::Add)?;
                Ok(None)
            }
            Self::Process | Self::Dispatch if args[0] != Value::Apdu => {
                cx.raised = Some(ExceptionClass::NullPointer);
                Ok(None)
            }
            Self::Process | Self::Dispatch => {
                let result = registry.dispatch(cx, owner & 0xff00, phase, self == Self::Process)?;
                if self == Self::Process {
                    if let Some(value) = result {
                        cx.raise_with_reason(
                            ExceptionClass::Iso,
                            if value == Value::Null { 0x6d00 } else { 0x6f00 },
                        );
                    }
                    Ok(None)
                } else {
                    Ok(result)
                }
            }
        }
    }
}

struct Registry {
    refs: usize,
    phases: usize,
}

impl Registry {
    fn initialize(cx: &mut Execution<'_>, id: usize, capacity: i16) -> Exec<()> {
        // Reserve both array slots and all three bytes per service before
        // publishing either reference. A failed constructor leaves no charge.
        if cx.application_array_count() + 2 > super::MAX_ARRAYS
            || capacity as usize * 3 > cx.remaining_heap_bytes()
        {
            cx.raise_with_reason(ExceptionClass::System, 5);
            return Ok(());
        }
        for (field, kind) in [ArrayKind::Reference, ArrayKind::Byte]
            .into_iter()
            .enumerate()
        {
            let Some(Value::Array(index, _)) =
                cx.allocate_array(kind, capacity, Lifetime::Persistent, false)
            else {
                break;
            };
            cx.objects
                .get(id)
                .and_then(|o| o.fields.get(field))
                .ok_or(FAULT)?
                .set((index + 1) as i16);
        }
        Ok(())
    }

    fn from_object(object: &HeapObject, arrays: &[HeapArray]) -> Option<Self> {
        let [refs, phases] = object.fields.as_slice() else {
            return None;
        };
        let index = |word: i16, kind| {
            let i = usize::try_from(word).ok()?.checked_sub(1)?;
            let array = arrays.get(i)?;
            (array.kind == kind
                && array.lifetime == Lifetime::Persistent
                && !array.global
                && !array.read_only)
                .then_some(i)
        };
        let refs = index(refs.get(), ArrayKind::Reference)?;
        let phases = index(phases.get(), ArrayKind::Byte)?;
        (arrays[refs].bytes.len() == 2 * arrays[phases].bytes.len())
            .then_some(Self { refs, phases })
    }

    fn service_at(&self, cx: &Execution<'_>, i: usize) -> Exec<Value> {
        let word = cx.arrays[self.refs]
            .bytes
            .as_chunks::<2>()
            .0
            .get(i)
            .ok_or(FAULT)?;
        Value::unpack_reference(i16::from_be_bytes(*word)).ok_or(FAULT)
    }

    fn update(&self, cx: &mut Execution<'_>, service: Value, phase: u8, add: bool) -> Exec<()> {
        if service == Value::Null {
            cx.raise_with_reason(ExceptionClass::Service, 1);
            return Ok(());
        }
        let slots = &cx.arrays[self.phases].bytes;
        let used = slots.iter().position(|&p| p == 0).unwrap_or(slots.len());
        for (i, &tag) in slots[..used].iter().enumerate() {
            if tag == phase && self.service_at(cx, i)? == service {
                if !add {
                    cx.arrays[self.refs]
                        .bytes
                        .copy_within(2 * (i + 1)..2 * used, 2 * i);
                    cx.arrays[self.phases].bytes.copy_within(i + 1..used, i);
                    self.write(cx, used - 1, Value::Null, 0)?;
                }
                return Ok(());
            }
        }
        if add {
            if used == slots.len() {
                cx.raise_with_reason(ExceptionClass::Service, 2);
            } else {
                self.write(cx, used, service, phase)?;
            }
        }
        Ok(())
    }

    fn write(&self, cx: &mut Execution<'_>, i: usize, service: Value, phase: u8) -> Exec<()> {
        let refs = Value::Array(self.refs, ArrayKind::Reference);
        cx.access_word_array(refs, i, Some(service), ArrayKind::Reference)?;
        if cx.raised.is_none() {
            cx.arrays[self.phases].bytes[i] = phase;
        }
        Ok(())
    }

    fn dispatch(
        &self,
        cx: &mut Execution<'_>,
        interface: u16,
        first_phase: u8,
        process: bool,
    ) -> Exec<Option<Value>> {
        for phase in first_phase..=3 {
            if phase == 3 && !matches!(cx.output, Outgoing::Started) {
                return Ok(Some(Value::Null));
            }
            for i in 0..cx.arrays[self.phases].bytes.len() {
                // A service can change registrations from its callback.
                let tag = cx.arrays[self.phases].bytes[i];
                if tag == 0 {
                    break;
                }
                if tag != phase {
                    continue;
                }
                let service = self.service_at(cx, i)?;
                let method = *cx
                    .interface_targets(service, interface)
                    .and_then(|v| v.get(usize::from(phase - 1)))
                    .ok_or(FAULT)?;
                let result = cx.invoke(
                    cx.internal_methods.get(method).ok_or(FAULT)?,
                    &[service, Value::Apdu],
                )?;
                if let Some(exception) = cx.raised {
                    return Ok(Some(cx.take_exception(exception)));
                }
                // A callback may abort the transaction in which the caller
                // constructed this dispatcher. Its array references then expire.
                if cx.deleted.contains(&Allocation::Array(self.refs)) {
                    cx.raised = Some(ExceptionClass::NullPointer);
                    return Ok(None);
                }
                if result.ok_or(FAULT)?.short()? != 0 {
                    break;
                }
            }
        }

        // Common Service Format stores the SW in P1/P2 and a one-byte output
        // length in P3, followed by the response at ISO7816.OFFSET_CDATA.
        let length = super::basic_service::output_length(cx);
        let maximum = if cx.no_chaining {
            cx.environment.transport.out_block_size() - 2
        } else {
            256
        };
        let sent = cx
            .output
            .length(length, maximum)
            .and_then(|()| cx.output.send(cx.buffer, 5, length));
        if let Err(error) = sent {
            cx.apdu_error(error);
        } else {
            let status = u16::from_be_bytes([cx.buffer[2], cx.buffer[3]]);
            if !process || status != 0x9000 {
                cx.raise_with_reason(ExceptionClass::Iso, status);
            }
        }
        Ok(None)
    }
}

pub(super) fn validate(
    object: &HeapObject,
    arrays: &[HeapArray],
    objects: &[HeapObject],
    interfaces: &InterfaceTable,
    interface: u16,
) -> Result<(), Error> {
    let registry = Registry::from_object(object, arrays).ok_or(Error::Encoding)?;
    let mut ended = false;
    let mut seen = alloc::collections::BTreeSet::new();
    for (&phase, &word) in arrays[registry.phases]
        .bytes
        .iter()
        .zip(arrays[registry.refs].bytes.as_chunks::<2>().0)
    {
        let service = Value::unpack_reference(i16::from_be_bytes(word)).ok_or(Error::Encoding)?;
        if phase == 0 && service == Value::Null {
            ended = true;
            continue;
        }
        if ended || !(1..=3).contains(&phase) || !seen.insert((phase, word)) {
            return Err(Error::Encoding);
        }
        let class = match service {
            Value::This => None,
            Value::Object(id) => Some(
                objects
                    .get(id)
                    .and_then(|o| o.class)
                    .ok_or(Error::Encoding)?,
            ),
            _ => return Err(Error::Encoding),
        };
        if !interfaces.implementations.contains_key(&(class, interface)) {
            return Err(Error::Encoding);
        }
    }
    Ok(())
}
