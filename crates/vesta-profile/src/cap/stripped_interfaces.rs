//! Local interfaces in a compact CAP without Descriptor (§§6.9, 6.13).
use super::*;

/// Bind interface tokens to each concrete receiver's public virtual slots.
pub(super) fn link<'a>(
    (applet, helpers): (&ClassInfo, &BTreeMap<u16, ClassInfo>),
    interfaces: &[u16],
    mut parents: BTreeMap<u16, Vec<u16>>,
    export: Option<&[u8]>,
    shareable: u16,
    entries: impl Iterator<Item = &'a (usize, Entry)>,
    table: &mut InterfaceTable,
) -> Result<()> {
    let exports = read_interface_exports(export)?;
    if exports
        .values()
        .any(|id| interfaces.binary_search(id).is_err())
    {
        return Err(Error::Encoding);
    }
    let methods: BTreeMap<_, _> = entries
        .filter_map(|(offset, entry)| match entry {
            Entry::Method(sig) => Some((*offset, sig)),
            _ => None,
        })
        .enumerate()
        .map(|(index, (offset, sig))| (offset, (index, sig)))
        .collect();
    for &id in interfaces {
        let ancestors = parents.get(&id).ok_or(Error::Encoding)?;
        let shared = ancestors.contains(&shareable);
        if (!shared && exports.values().any(|&exported| exported == id))
            || ancestors
                .iter()
                .any(|parent| *parent != shareable && interfaces.binary_search(parent).is_err())
        {
            return Err(Error::Unsupported);
        }
        let mut count = None;
        let receivers = core::iter::once((None, applet)).chain(
            helpers
                .values()
                .filter(|h| !h.extends_applet)
                .map(|h| (Some(h.offset), h)),
        );
        for (owner, class) in receivers {
            let Some(slots) = class.interfaces.declared.get(&id) else {
                continue;
            };
            if shared && owner.is_some() {
                return Err(Error::Unsupported);
            }
            // Different classes can implement a token at different slots,
            // but invokeinterface has just one signature for that token.
            if count.replace(slots.len()).is_some_and(|n| n != slots.len()) {
                return Err(Error::Encoding);
            }
            let mut targets = Vec::with_capacity(slots.len());
            for (token, &slot) in slots.iter().enumerate() {
                let (index, sig) = implementation(class, owner, slot, &methods)?;
                bind_method(table, id, token as u8, sig)?;
                targets.push(index);
            }
            table.implementations.insert((owner, id), targets);
        }
        if count.is_none() && !ancestors.is_empty() {
            return Err(Error::Unsupported);
        }
        if shared {
            let signatures = table.methods.range((id, 0)..=(id, u8::MAX));
            if let Some(descriptors) = signatures.map(|(_, sig)| descriptor(sig)).collect() {
                table.descriptors.insert(id, descriptors);
            }
        }
    }
    table.exported = exports;
    // Class components already carry the ancestry of some framework interfaces.
    for (id, ancestors) in core::mem::take(&mut table.parents) {
        parents.entry(id).or_insert(ancestors);
    }
    table.link_parents(parents)
}

// JCVM §6.9.2.4 maps each interface token to a virtual token in this
// receiver's class. The method offset alone does not establish ownership.
fn implementation<'a>(
    class: &ClassInfo,
    owner: Option<u16>,
    slot: u8,
    methods: &BTreeMap<usize, (usize, &'a MethodSignature)>,
) -> Result<(usize, &'a MethodSignature)> {
    if slot >= 128 {
        return Err(Error::Encoding);
    }
    let address = class.virtual_offset(slot).ok_or(Error::Encoding)?;
    let &(index, sig) = methods.get(&address).ok_or(Error::Unsupported)?;
    let (invocation, receiver) = match owner {
        Some(c) => (Invocation::HelperVirtual(c, slot), MethodType::Helper(c)),
        None => (Invocation::Virtual(slot), MethodType::This),
    };
    if sig.invocation != invocation || sig.arguments.first() != Some(&receiver) {
        return Err(Error::Unsupported);
    }
    Ok((index, sig))
}

// The receiver is class-specific. All other argument and result types
// must agree with the first implementation of this interface method.
fn bind_method(
    table: &mut InterfaceTable,
    id: u16,
    token: u8,
    sig: &MethodSignature,
) -> Result<()> {
    use alloc::collections::btree_map::Entry;
    match table.methods.entry((id, token)) {
        Entry::Occupied(entry) => {
            let previous = entry.get();
            if previous.arguments[1..] != sig.arguments[1..] || previous.result != sig.result {
                return Err(Error::Encoding);
            }
        }
        Entry::Vacant(entry) => {
            let mut signature = sig.clone();
            signature.invocation = Invocation::Static;
            Shared::make_mut(&mut signature.arguments)[0] = MethodType::Interface(id);
            entry.insert(signature);
        }
    }
    Ok(())
}

// Only int and void have unambiguous Java descriptors in stripped bytecode.
// The implicit receiver is absent from the Java method descriptor.
fn descriptor(sig: &MethodSignature) -> Option<Vec<DescriptorType>> {
    let args = &sig.arguments[1..];
    if !args
        .iter()
        .chain(&sig.result)
        .all(|ty| *ty == MethodType::Int)
    {
        return None;
    }
    let mut types = alloc::vec![DescriptorType::Primitive(5); args.len()];
    types.push(DescriptorType::Primitive(if sig.result.is_some() {
        5
    } else {
        1
    }));
    Some(types)
}
