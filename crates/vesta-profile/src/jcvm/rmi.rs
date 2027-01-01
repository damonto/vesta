//! Java Card 3.1 RMI service, JCRE chapter 8.
use super::{
    pack_object, ArrayKind, ExceptionClass, Exec, Execution, FieldType, InterfaceTable, Lifetime,
    MethodType, Native, Op, Outgoing, Program, Shared, Value, FAULT,
};
use crate::cap::DescriptorType;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::cell::Cell;

mod wire;

pub(crate) const SERVICE_FIELDS: [FieldType; 4] = [
    FieldType::Object,
    FieldType::Byte,
    FieldType::ObjectArray,
    FieldType::ByteArray,
];

fn service_fields<'a>(
    obj: &'a super::HeapObject,
    table: &InterfaceTable,
) -> Exec<&'a [core::cell::Cell<i16>; 4]> {
    let offset = table.rmi_service_offset(obj.class).ok_or(FAULT)?;
    obj.fields
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(FAULT)
}

// The applet receiver lives in the instance field image. Its ordinary helper
// objects have separate field vectors in the movable Java heap.
fn remote_class(
    receiver: Value,
    objects: &[super::HeapObject],
    table: &InterfaceTable,
) -> Option<u16> {
    match receiver {
        Value::This => table.remote_applet_class,
        Value::Object(id) => objects
            .get(id)?
            .class
            .filter(|c| table.remote_classes.contains_key(c)),
        _ => None,
    }
}

fn export_flag<'a>(cx: &'a Execution<'_>, receiver: Value) -> Option<&'a Cell<i16>> {
    remote_class(receiver, cx.objects, cx.environment.interfaces?)?;
    match receiver {
        Value::This => cx.fields.last(),
        Value::Object(id) => cx.objects.get(id)?.fields.last(),
        _ => None,
    }
}

// The low bit is the original persistent export flag. The remaining bits
// travel with the object through collection and snapshot reconstruction.
fn remote_id(word: i16) -> u16 {
    (word as u16) >> 1
}

pub(crate) fn assigned_ids<'a>(
    applet_word: Option<i16>,
    objects: &'a [super::HeapObject],
    table: &'a InterfaceTable,
) -> impl Iterator<Item = u16> + 'a {
    applet_word
        .filter(|_| table.remote_applet_class.is_some())
        .into_iter()
        .chain(objects.iter().filter_map(|obj| {
            obj.class
                .filter(|class| table.remote_classes.contains_key(class))?;
            Some(obj.fields.last()?.get())
        }))
        .map(remote_id)
        .filter(|&id| id != 0)
}

fn assign_id(cx: &mut Execution<'_>, receiver: Value) -> Exec<Option<u16>> {
    let flag = export_flag(cx, receiver).ok_or(FAULT)?;
    let id = remote_id(flag.get());
    if id != 0 {
        return Ok(Some(id));
    }
    let table = cx.environment.interfaces.ok_or(FAULT)?;
    let mut occupied = cx
        .environment
        .other_profile_rmi_ids
        .map_or_else(Vec::new, |ids| ids());
    for peer in cx.environment.peer_applets {
        if peer.aid() != cx.environment.aids[cx.environment.current] {
            peer.append_remote_ids(&mut occupied);
        }
    }
    occupied.extend(assigned_ids(
        cx.fields.last().map(Cell::get),
        cx.objects,
        table,
    ));
    occupied.sort_unstable();
    let mut id = 1u16;
    for used in occupied {
        if used > id {
            break;
        }
        if used == id {
            id += 1;
        }
    }
    if id > i16::MAX as u16 {
        return Ok(None);
    }
    let bits = (id << 1) as i16;
    flag.set(bits | (flag.get() & 1));
    // Publication is JCRE state. Abort restores the old export bit but keeps
    // the identity of any object already handed to a client.
    if let Some(tx) = &mut cx.transaction {
        let saved = match receiver {
            Value::This => tx.fields.last_mut(),
            Value::Object(i) => {
                let end: usize = cx.objects[..=i].iter().map(|o| o.fields.len()).sum();
                end.checked_sub(1).and_then(|n| tx.object_fields.get_mut(n))
            }
            _ => None,
        }
        .ok_or(FAULT)?;
        *saved = bits | (*saved & 1);
        tx.dirty = true;
    }
    cx.dirty.set(true);
    Ok(Some(id))
}

fn exported_before(cx: &Execution<'_>, receiver: Value) -> bool {
    let Some(tx) = &cx.transaction else {
        return true;
    };
    match receiver {
        Value::This => tx.fields.last().is_some_and(|w| w & 1 != 0),
        Value::Object(id) if id < tx.object_count => {
            let end: usize = cx.objects[..=id].iter().map(|o| o.fields.len()).sum();
            end.checked_sub(1)
                .and_then(|n| tx.object_fields.get(n))
                .is_some_and(|w| w & 1 != 0)
        }
        _ => false,
    }
}

#[derive(Clone)]
pub(crate) struct InterfaceName {
    pub package: Shared<[u8]>,
    pub name: Shared<[u8]>,
}

pub(crate) struct RemoteClass {
    pub name: Vec<u8>,
    pub modifier: Vec<u8>,
    pub interfaces: Vec<InterfaceName>,
    pub methods: BTreeMap<u16, (usize, Vec<DescriptorType>)>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Method {
    ConstructService,
    ConstructRemote,
    SetInstruction,
    Export,
    Unexport,
    Process,
}

impl Program {
    pub(crate) fn rmi_callback(interfaces: Shared<InterfaceTable>) -> Self {
        let mut program = Self::default_service_callback(interfaces);
        program.ops = vec![
            Op::Load(0, true),
            Op::Load(1, true),
            Op::Native(Native::Rmi(0, Method::Process, None)),
            Op::Return(Some(MethodType::Short)),
        ];
        program.stack = 2;
        program
    }
}

impl Method {
    pub(super) fn has_receiver(self) -> bool {
        !matches!(self, Self::Export | Self::Unexport)
    }
    pub(super) fn arity(self) -> usize {
        match self {
            Self::ConstructRemote | Self::Export | Self::Unexport => 1,
            _ => 2,
        }
    }
    pub(super) fn invoke(self, cx: &mut Execution<'_>, args: &[Value]) -> Exec<Option<Value>> {
        let Some((&receiver, rest)) = args.split_first() else {
            return Err(FAULT);
        };
        if matches!(self, Self::ConstructRemote | Self::Export | Self::Unexport) {
            if let Some(flag) = export_flag(cx, receiver) {
                flag.set((flag.get() & !1) | i16::from(self != Self::Unexport));
                cx.dirty.set(true);
            } else {
                cx.raised = Some(if receiver == Value::Null {
                    ExceptionClass::NullPointer
                } else {
                    ExceptionClass::Security
                });
            }
            return Ok(None);
        }
        let id = match receiver {
            Value::Object(id) => id,
            Value::Null => {
                cx.raised = Some(ExceptionClass::NullPointer);
                return Ok(None);
            }
            _ => {
                cx.raised = Some(ExceptionClass::Security);
                return Ok(None);
            }
        };
        match (self, rest) {
            (Self::ConstructService, [root]) => initialize(cx, id, *root)?,
            (Self::SetInstruction, [Value::Short(ins)]) => {
                service_fields(
                    cx.objects.get(id).ok_or(FAULT)?,
                    cx.environment.interfaces.ok_or(FAULT)?,
                )?[1]
                    .set(i16::from(*ins as i8));
                cx.dirty.set(true);
            }
            (Self::Process, [Value::Apdu]) => return process(cx, id),
            (Self::Process, [Value::Null]) => cx.raised = Some(ExceptionClass::NullPointer),
            _ => return Err(FAULT),
        }
        Ok(None)
    }
}

const SESSION_SLOTS: usize = 8;
fn initialize(cx: &mut Execution<'_>, id: usize, root: Value) -> Exec<()> {
    if root == Value::Null {
        cx.raised = Some(ExceptionClass::NullPointer);
        return Ok(());
    }
    if cx.application_array_count() + 2 > super::MAX_ARRAYS
        || cx.available_data(Lifetime::Deselect) < SESSION_SLOTS * 2 + 3
    {
        cx.raise_with_reason(ExceptionClass::System, 2);
        return Ok(());
    }
    let (ty, index) = root.persistent_reference(cx.pins).ok_or(FAULT)?;
    let word = pack_object(ty, index).ok_or(FAULT)?;
    let Some(Value::Array(refs, _)) = cx.allocate_array(
        ArrayKind::Reference,
        SESSION_SLOTS as i16,
        Lifetime::Deselect,
        false,
    ) else {
        return Ok(());
    };
    let Some(Value::Array(state, _)) =
        cx.allocate_array(ArrayKind::Byte, 3, Lifetime::Deselect, false)
    else {
        return Ok(());
    };
    let obj = cx.objects.get(id).ok_or(FAULT)?;
    let [initial, instruction, ref_array, session] =
        service_fields(obj, cx.environment.interfaces.ok_or(FAULT)?)?;
    initial.set(word);
    instruction.set(0x38);
    ref_array.set((refs + 1) as i16);
    session.set((state + 1) as i16);
    cx.dirty.set(true);
    Ok(())
}

struct Session {
    refs: usize,
    state: usize,
    root: Value,
    next_ins: u8,
}
impl Session {
    fn read(
        object: &super::HeapObject,
        arrays: &[super::HeapArray],
        table: &InterfaceTable,
    ) -> Exec<Self> {
        let [root, next, refs, state] = service_fields(object, table)?;
        let array = |index: i16, kind, length| {
            let i = usize::try_from(index).ok()?.checked_sub(1)?;
            let a = arrays.get(i)?;
            (a.kind == kind
                && a.lifetime == Lifetime::Deselect
                && !a.global
                && !a.read_only
                && a.bytes.len() == length)
                .then_some(i)
        };
        Ok(Self {
            refs: array(refs.get(), ArrayKind::Reference, 2 * SESSION_SLOTS).ok_or(FAULT)?,
            state: array(state.get(), ArrayKind::Byte, 3).ok_or(FAULT)?,
            root: Value::unpack_reference(root.get()).ok_or(FAULT)?,
            next_ins: next.get() as u8,
        })
    }
    fn descriptor(&self, cx: &mut Execution<'_>, value: Value, initial: bool) -> Exec<Vec<u8>> {
        if value == Value::Null {
            return Ok(vec![0x81, 0xff, 0xff]);
        }
        let table = cx.environment.interfaces.ok_or(FAULT)?;
        let Some(class) = remote_class(value, cx.objects, table) else {
            cx.raised = Some(ExceptionClass::Security);
            return Ok(Vec::new());
        };
        let remote = table.remote_classes.get(&class).ok_or(FAULT)?;
        let (ty, index) = value.persistent_reference(cx.pins).ok_or(FAULT)?;
        let encoded = pack_object(ty, index).ok_or(FAULT)?.to_be_bytes();
        let slots = cx.arrays[self.refs].bytes.as_chunks::<2>().0;
        // An issued reference stays callable until deselection. Publishing it
        // again is a new export check, even when its slot already exists.
        if export_flag(cx, value).ok_or(FAULT)?.get() & 1 == 0 {
            if initial {
                return Ok(vec![0x81, 0xff, 0xff]);
            }
            cx.raise_with_reason(ExceptionClass::Service, 7);
            return Ok(Vec::new());
        }
        if !exported_before(cx, value) {
            cx.raise_with_reason(ExceptionClass::Transaction, 1);
            return Ok(Vec::new());
        }
        let Some(slot) = slots
            .iter()
            .position(|r| r == &encoded)
            .or_else(|| slots.iter().position(|w| *w == [0, 0]))
        else {
            return Ok(error(6));
        };
        let mut out = vec![0x81, 0, 0];
        let append = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes)
        };
        append(&mut out, &remote.modifier);
        if cx.arrays[self.state].bytes[1] != 0 {
            out.push(remote.interfaces.len() as u8);
            let mut previous = &[][..];
            for name in &remote.interfaces {
                let package = name.package.as_ref();
                append(&mut out, if package == previous { &[] } else { package });
                append(&mut out, &name.name);
                previous = package;
            }
        } else {
            append(&mut out, &table.rmi_package_name);
            append(&mut out, &remote.name);
        }
        if out.len() > if initial { 247 } else { 256 } {
            return Ok(error(5));
        }
        let Some(id) = assign_id(cx, value)? else {
            return Ok(error(6));
        };
        out[1..3].copy_from_slice(&id.to_be_bytes());
        cx.arrays[self.refs].bytes[slot * 2..slot * 2 + 2].copy_from_slice(&encoded);
        Ok(out)
    }
    fn call(&self, cx: &mut Execution<'_>) -> Exec<Vec<u8>> {
        // Services in the input phase can update the CSF data before dispatch.
        if cx.received.is_none() {
            cx.receive(5);
        }
        let count = usize::from(cx.buffer[4]);
        let data = cx.buffer.get(5..5 + count).ok_or(FAULT)?.to_vec();
        let [hi, lo, mh, ml, params @ ..] = data.as_slice() else {
            return Ok(error(3));
        };
        let id = u16::from_be_bytes([*hi, *lo]);
        let Some(target) = cx.arrays[self.refs]
            .bytes
            .as_chunks::<2>()
            .0
            .iter()
            .find_map(|word| {
                let target = Value::unpack_reference(i16::from_be_bytes(*word))?;
                let flag = export_flag(cx, target)?;
                let issued = remote_id(flag.get());
                (id != 0 && id == issued).then_some(target)
            })
        else {
            return Ok(error(1));
        };
        let table = cx.environment.interfaces.ok_or(FAULT)?;
        let Some(class) = remote_class(target, cx.objects, table) else {
            return Ok(error(1));
        };
        let remote = table.remote_classes.get(&class).ok_or(FAULT)?;
        let Some((index, sig)) = remote.methods.get(&u16::from_be_bytes([*mh, *ml])) else {
            return Ok(error(2));
        };
        let (result, signature) = sig.split_last().ok_or(FAULT)?;
        let mut args = match wire::arguments(cx, signature, params) {
            Ok(a) => a,
            Err(code) => return Ok(error(code)),
        };
        args.insert(0, target);
        cx.in_remote_method = true;
        let value = cx.invoke(cx.internal_methods.get(*index).ok_or(FAULT)?, &args);
        cx.in_remote_method = false;
        let value = value?;
        if let Some(e) = cx.raised {
            return Ok(wire::exception(cx, e));
        }
        if matches!(result, DescriptorType::Reference { array: false, .. }) {
            self.descriptor(cx, value.ok_or(FAULT)?, false)
        } else {
            Ok(wire::result(cx, *result, value).unwrap_or_else(error))
        }
    }
}
fn error(code: u16) -> Vec<u8> {
    let [hi, lo] = code.to_be_bytes();
    vec![0x99, hi, lo]
}
fn process(cx: &mut Execution<'_>, id: usize) -> Exec<Option<Value>> {
    let session = Session::read(
        cx.objects.get(id).ok_or(FAULT)?,
        cx.arrays,
        cx.environment.interfaces.ok_or(FAULT)?,
    )?;
    let state = &cx.arrays[session.state].bytes;
    let [cla, ins, p1, p2] = cx.buffer[..4].try_into().map_err(|_| FAULT)?;
    let select = cx.selecting
        && (cla & 0xfc == 0 || cla & 0xf0 == 0x40)
        && ins == 0xa4
        && p1 == 4
        && p2 & !0x13 == 0;
    let invoke = state[0] != 0
        && (cla & 0xd0 == 0x80 || cla & 0xd0 == 0xc0)
        && ins == state[2]
        && [p1, p2] == [2, 2];
    if !select && !invoke {
        return Ok(Some(Value::Short(0)));
    }
    if cx.delegated.is_some() {
        cx.raised = Some(ExceptionClass::Security);
        return Ok(None);
    }
    if !matches!(cx.output, Outgoing::Idle)
        || cx.received.is_some_and(|n| n != cx.incoming.len())
        || cx.cdata_offset != 5
        || cx.incoming.len() > 255
    {
        cx.raise_with_reason(ExceptionClass::Service, 4);
        return Ok(None);
    }
    let output = if select {
        cx.arrays[session.state]
            .bytes
            .copy_from_slice(&[1, p2 & 0x10, session.next_ins]);
        let reference = session.descriptor(cx, session.root, true)?;
        let n = reference.len() as u8;
        let mut bytes = vec![
            0x6f,
            n + 7,
            0x6e,
            n + 5,
            0x5e,
            n + 3,
            2,
            2,
            session.next_ins,
        ];
        bytes.extend(reference);
        bytes
    } else {
        session.call(cx)?
    };
    if cx.raised.is_some() {
        return Ok(None);
    }
    let length = output.len();
    cx.buffer
        .get_mut(5..5 + length)
        .ok_or(FAULT)?
        .copy_from_slice(&output);
    cx.buffer[2..4].copy_from_slice(&0x9000u16.to_be_bytes());
    cx.buffer[4] = length as u8;
    cx.csf_length_256 = length == 256;
    cx.output.start().map_err(|_| FAULT)?;
    Ok(Some(Value::Short(1)))
}

// Session arrays are private to the native service and clear on deselection.
// Only references explicitly issued by this instance are eligible for INVOKE.
pub(super) fn validate(
    object: &super::HeapObject,
    arrays: &[super::HeapArray],
    objects: &[super::HeapObject],
    table: &InterfaceTable,
    applet_word: Option<i16>,
) -> crate::Result<()> {
    use crate::Error;
    let session = Session::read(object, arrays, table).map_err(|_| Error::Encoding)?;
    let remote = |value| remote_class(value, objects, table).is_some();
    if !remote(session.root) {
        return Err(Error::Encoding);
    }
    let state = &arrays[session.state].bytes;
    if !matches!(state.as_slice(), [0, 0, 0] | [1, 0 | 0x10, _]) {
        return Err(Error::Encoding);
    }
    let mut seen = alloc::collections::BTreeSet::new();
    let mut empty = false;
    for word in arrays[session.refs].bytes.as_chunks::<2>().0.iter() {
        let value = Value::unpack_reference(i16::from_be_bytes(*word)).ok_or(Error::Encoding)?;
        if value == Value::Null {
            empty = true;
        } else {
            if empty || state[0] == 0 || !remote(value) || !seen.insert(*word) {
                return Err(Error::Encoding);
            }
            let flag = match value {
                Value::This => applet_word,
                Value::Object(i) => objects[i].fields.last().map(Cell::get),
                _ => None,
            }
            .ok_or(Error::Encoding)?;
            if remote_id(flag) == 0 {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(())
}
