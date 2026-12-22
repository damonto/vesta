//! TS 31.130 §9. Persist each registration in the calculator's instance heap.
use super::{
    aid, instance_payload, instance_usage, pack_object, shareable, AppletEnvironment, Error,
    ExceptionClass, Exec, Execution, HeapObject, InstanceFields, InterfaceTable, Lifetime, Program,
    Value, FAULT, MAX_HEAP_BYTES, MAX_OBJECTS,
};
use alloc::vec::Vec;
use core::{cell::Cell, mem::size_of};

const RECORD_BYTES: usize = size_of::<[i16; 10]>();

pub(crate) fn record_class(package: u8) -> u16 {
    u16::from_be_bytes([package, 0x80])
}

pub(crate) fn record<'a>(
    objects: &'a [HeapObject],
    package: u8,
    aid: &[u8],
) -> Option<(usize, &'a HeapObject)> {
    objects.iter().enumerate().find(|(_, o)| {
        o.class == Some(record_class(package))
            && o.fields.len() == 10
            && o.fields[0].get() != 0
            && o.fields[1].get() as usize == aid.len()
            && o.fields[2..]
                .iter()
                .flat_map(|v| v.get().to_be_bytes())
                .take(aid.len())
                .eq(aid.iter().copied())
    })
}

/// Snapshot identities use nine canonical words (length and zero-padded AID).
pub(crate) fn identities(
    objects: &[HeapObject],
    package: u8,
) -> impl Iterator<Item = [i16; 9]> + '_ {
    objects
        .iter()
        .filter(move |o| {
            o.class == Some(record_class(package)) && o.fields.len() == 10 && o.fields[0].get() != 0
        })
        .map(|o| core::array::from_fn(|i| o.fields[i + 1].get()))
}

pub(crate) fn active(
    obj: &HeapObject,
    objects: &[HeapObject],
    iface: &InterfaceTable,
) -> crate::Result<bool> {
    let [receiver, length, words @ ..] = obj.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    if words.len() != 8 {
        return Err(Error::Encoding);
    }
    if receiver.get() == 0 {
        return obj
            .fields
            .iter()
            .all(|v| v.get() == 0)
            .then_some(false)
            .ok_or(Error::Encoding);
    }
    let length = usize::try_from(length.get()).map_err(|_| Error::Encoding)?;
    let name: Vec<_> = words.iter().flat_map(|v| v.get().to_be_bytes()).collect();
    if !(5..=16).contains(&length)
        || !crate::is_usim_aid(&name[..length])
        || name[length..].iter().any(|v| *v != 0)
    {
        return Err(Error::Encoding);
    }
    let class = match Value::unpack_reference(receiver.get()) {
        Some(Value::This) => None,
        Some(Value::Object(i)) => Some(
            objects
                .get(i)
                .and_then(|o| o.class)
                .ok_or(Error::Encoding)?,
        ),
        _ => return Err(Error::Encoding),
    };
    let calc = u16::from_be_bytes([iface.suci_package.ok_or(Error::Encoding)?, 0]);
    iface
        .implementations
        .contains_key(&(class, calc))
        .then_some(true)
        .ok_or(Error::Encoding)
}

fn target(
    files: crate::ProfileFiles<'_>,
    explicit: Option<&aid::Name>,
    owner: Option<&[u8]>,
) -> Option<(Vec<u8>, bool)> {
    let usim = files.directories.iter().find(|d| {
        d.is_present()
            && d.is_application()
            && crate::is_usim_aid(&d.application)
            && explicit.is_none_or(|a| a.as_slice() == d.application)
    })?;
    let issuer = files
        .provisioning
        .iter()
        .find(|r| r.tag == 0xa6)
        .and_then(|r| crate::security_domain::SecurityDomain::parse(&r.encoded_fields).ok());
    Some((
        usim.application.clone(),
        owner.is_none() || owner == issuer.map(|sd| sd.aid),
    ))
}

/// Retain only the modified registry slot in a caller's Java transaction.
#[derive(Clone)]
pub(super) struct Undo {
    pub(super) peer: usize,
    slot: usize,
    previous: Option<[i16; 10]>,
    dirty: bool,
}

impl Undo {
    pub(super) fn restore(self, peers: &[crate::Applet]) {
        peers[self.peer].restore_suci_record(self.slot, self.previous, self.dirty);
    }
}

fn encoded(calc: Value, aid: &[u8]) -> Exec<[i16; 10]> {
    let mut words = [0; 10];
    let (kind, id) = calc.persistent_reference(&[]).ok_or(FAULT)?;
    words[0] = pack_object(kind, id).ok_or(FAULT)?;
    words[1] = aid.len() as i16;
    for (word, pair) in words[2..].iter_mut().zip(aid.chunks(2)) {
        *word = i16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
    }
    Ok(words)
}

fn apply(objects: &mut Vec<HeapObject>, package: u8, slot: usize, words: [i16; 10]) {
    if let Some(existing) = objects.get(slot) {
        for (word, value) in existing.fields.iter().zip(words) {
            word.set(value);
        }
    } else {
        objects.push(HeapObject {
            class: Some(record_class(package)),
            fields: words.into_iter().map(Cell::new).collect(),
            ..Default::default()
        });
    }
}

enum Failure {
    Exception(ExceptionClass, u16),
    Status(u16),
}

impl From<u16> for Failure {
    fn from(status: u16) -> Self {
        Self::Status(status)
    }
}

type RegistryResult<T> = core::result::Result<T, Failure>;

fn slot(
    objects: &[HeapObject],
    package: u8,
    aid: &[u8],
    calc: Value,
    register: bool,
) -> RegistryResult<usize> {
    let existing = record(objects, package, aid);
    if register {
        if existing.is_some() {
            return Err(Failure::Exception(ExceptionClass::Suci, 2));
        }
        return Ok(objects
            .iter()
            .position(|o| o.class == Some(record_class(package)) && o.fields[0].get() == 0)
            .unwrap_or(objects.len()));
    }
    existing
        .filter(|(_, o)| Value::unpack_reference(o.fields[0].get()) == Some(calc))
        .map(|(i, _)| i)
        .ok_or(Failure::Exception(ExceptionClass::Suci, 3))
}

fn change(
    cx: &mut Execution<'_>,
    package: u8,
    aid: &[u8],
    calc: Value,
    register: bool,
) -> RegistryResult<()> {
    let owner = match calc {
        Value::Shared(r) => usize::from(r.owner),
        _ => cx.environment.current,
    };
    if register {
        let interface = u16::from_be_bytes([package, 0]);
        let implements = match calc {
            Value::Shared(r) => cx.peer_interface(r, interface).is_some(),
            _ => cx.interface_targets(calc, interface).is_some(),
        };
        if !implements {
            return Err(Failure::Exception(ExceptionClass::Suci, 4));
        }
        if owner != cx.environment.current && record(cx.objects, package, aid).is_some() {
            return Err(Failure::Exception(ExceptionClass::Suci, 2));
        }
        for (index, peer) in cx.environment.peer_applets.iter().enumerate() {
            if index != owner && index != cx.environment.current && peer.has_suci_calculator(aid)? {
                return Err(Failure::Exception(ExceptionClass::Suci, 2));
            }
        }
    }
    let local = match calc {
        Value::Shared(r) => r.local_value(),
        other => other,
    };
    let words = if register {
        encoded(local, aid)?
    } else {
        [0; 10]
    };
    if owner == cx.environment.current {
        let slot = slot(cx.objects, package, aid, local, register)?;
        if slot == cx.objects.len()
            && (slot == MAX_OBJECTS || cx.available_data(Lifetime::Persistent) < RECORD_BYTES)
        {
            return Err(Failure::Exception(ExceptionClass::System, 2));
        }
        apply(cx.objects, package, slot, words);
        cx.dirty.set(true);
        return Ok(());
    }
    let peer = cx.environment.peer_applets.get(owner).ok_or(FAULT)?;
    let own_charge = if cx.environment.quota.specified() {
        cx.environment
            .quota
            .charge(cx.usage(cx.heap_payload()))
            .nonvolatile
    } else {
        0
    };
    if let Some(grant) = cx
        .environment
        .grant
        .filter(|g| g.limit() != Default::default())
    {
        grant
            .settle(cx.environment.quota.charge(cx.usage(cx.heap_payload())))
            .map_err(|_| Failure::Exception(ExceptionClass::System, 2))?;
    }
    let granted = peer.grant.limit().nonvolatile;
    let peer_charge = peer.memory_charge().nonvolatile;
    let pool = cx.environment.available_memory.map_or(u32::MAX, |m| {
        m.nonvolatile
            .saturating_add(peer_charge)
            .saturating_sub(own_charge)
            .saturating_sub(
                cx.environment
                    .writable_files
                    .and_then(|s| s.file_growth())
                    .unwrap_or(0),
            )
    });
    peer.peer_method(|linked, heap, dirty, _| {
        let Some(package) = linked.interfaces.suci_package else {
            return Err(Failure::Exception(ExceptionClass::Suci, 3));
        };
        let slot = slot(heap.objects, package, aid, local, register)?;
        if slot == heap.objects.len() {
            let payload = instance_payload(
                heap.objects,
                heap.arrays,
                linked.interfaces.registry_class,
                None,
            );
            let bytes = instance_usage(
                payload,
                heap.slots.len(),
                heap.engines.len(),
                heap.pins,
                Some(&linked.interfaces),
            )
            .nonvolatile;
            if slot >= MAX_OBJECTS
                || payload.0 + payload.1 + RECORD_BYTES > MAX_HEAP_BYTES
                || (peer.quota.specified() || granted.is_some())
                    && bytes.saturating_add(RECORD_BYTES as u32)
                        > granted
                            .unwrap_or(pool)
                            .min(peer.quota.nonvolatile.unwrap_or(u32::MAX))
            {
                return Err(Failure::Exception(ExceptionClass::System, 2));
            }
        }
        let previous = heap
            .objects
            .get(slot)
            .map(|o| core::array::from_fn(|i| o.fields[i].get()));
        if let Some(tx) = cx.transaction.as_mut() {
            let cost = size_of::<shareable::PeerUndo>() as i16;
            if tx.unused_capacity < cost {
                return Err(Failure::Exception(ExceptionClass::Transaction, 3));
            }
            tx.unused_capacity -= cost;
            tx.peer_changes.push(shareable::PeerUndo::Suci(Undo {
                peer: owner,
                slot,
                previous,
                dirty: dirty.get(),
            }));
        }
        if let Some(storage) = cx.environment.writable_files {
            storage.before_peer_suci(owner, slot, previous, dirty.get());
        }
        apply(heap.objects, package, slot, words);
        dirty.set(true);
        Ok(())
    })
    .ok_or(FAULT)??;
    if granted.is_some() {
        peer.grant
            .settle(peer.allocated_or_reserved_memory())
            .map_err(|_| Failure::Exception(ExceptionClass::System, 2))?;
    }
    Ok(())
}

pub(super) fn update(
    cx: &mut Execution<'_>,
    package: u8,
    requested: Option<Value>,
    calc: Value,
    register: bool,
) -> Exec<()> {
    if requested == Some(Value::Null) || calc == Value::Null {
        cx.raised = Some(ExceptionClass::NullPointer);
        return Ok(());
    }
    let name = requested
        .map(|v| aid::Name::resolve(cx, v))
        .transpose()
        .map_err(|_| FAULT)?;
    let env = &cx.environment;
    let owner = match calc {
        Value::Shared(r) => env
            .peer_applets
            .get(usize::from(r.owner))
            .ok_or(FAULT)?
            .security_domain(),
        _ => env.suci_owner,
    };
    let target = if let Some(storage) = env.writable_files {
        target(storage.view(&storage.borrow_files()), name.as_ref(), owner)
    } else {
        env.files.and_then(|f| target(f, name.as_ref(), owner))
    };
    match target {
        None if requested.is_some() => cx.raise_with_reason(ExceptionClass::System, 4),
        None => cx.raise_with_reason(ExceptionClass::Suci, 1),
        Some((_, false)) if register => cx.raise_with_reason(ExceptionClass::Suci, 5),
        Some((aid, _)) => match change(cx, package, &aid, calc, register) {
            Ok(()) => (),
            Err(Failure::Exception(class, reason)) => cx.raise_with_reason(class, reason),
            Err(Failure::Status(sw)) => return Err(sw),
        },
    }
    Ok(())
}

impl Program {
    pub(crate) fn suci_callback(
        &self,
        aid: &[u8],
        channel: u8,
        fields: InstanceFields<'_>,
        dirty: &Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<Vec<u8>> {
        // The global JCRE byte buffer cannot escape into persistent Java fields.
        const MAX: i16 = i16::MAX;
        let mut buffer = alloc::vec![0; MAX as usize];
        let mut cx = self.instance_execution(fields, dirty, environment, &mut buffer, channel);
        let package = self.interfaces.suci_package.ok_or(FAULT)?;
        let (_, entry) = record(cx.objects, package, aid).ok_or(FAULT)?;
        let receiver = Value::unpack_reference(entry.fields[0].get()).ok_or(FAULT)?;
        let method = *cx
            .interface_targets(receiver, u16::from_be_bytes([package, 0]))
            .and_then(|m| m.first())
            .ok_or(FAULT)?;
        let call = self.internal_methods.get(method).ok_or(FAULT)?.execute(
            &mut cx,
            &[receiver, Value::Buffer, Value::Short(0), Value::Short(MAX)],
        );
        let Some(Value::Short(length @ 1..=MAX)) = cx.finish(call).map_err(|_| FAULT)? else {
            return Err(FAULT);
        };
        drop(cx);
        buffer.truncate(length as usize);
        Ok(buffer)
    }
}
