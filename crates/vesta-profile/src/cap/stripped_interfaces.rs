//! Local Shareable interfaces in a compact CAP without Descriptor (§§6.9, 6.13).
use super::*;

/// Bind local interface tokens using the applet's virtual method table.
pub(super) fn link<'a>(
    applet: &ClassInfo,
    interfaces: &[u16],
    mut parents: BTreeMap<u16, Vec<u16>>,
    export: Option<&[u8]>,
    shareable: u16,
    entries: impl Iterator<Item = &'a (usize, Entry)>,
    table: &mut InterfaceTable,
) -> Result<()> {
    let exports = read_interface_exports(export)?;
    if exports.values().any(|id| !interfaces.contains(id)) {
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
    // Class lists transitive superinterfaces and the concrete receiver's slots
    // for each. A declaration without an implementation has no slot table.
    for &id in interfaces {
        let ancestors = parents.get(&id).ok_or(Error::Encoding)?;
        // A package-private marker has no inherited methods or external ABI.
        // Existing class mappings retain any empty implementation tables.
        if ancestors.is_empty()
            && !exports.values().any(|&exported| exported == id)
            && applet
                .interfaces
                .declared
                .get(&id)
                .is_none_or(Vec::is_empty)
        {
            continue;
        }
        if !ancestors.contains(&shareable)
            || ancestors
                .iter()
                .any(|parent| *parent != shareable && !interfaces.contains(parent))
        {
            return Err(Error::Unsupported);
        }
        let slots = applet
            .interfaces
            .declared
            .get(&id)
            .ok_or(Error::Unsupported)?;
        let mut targets = Vec::with_capacity(slots.len());
        let mut declarations = Some(Vec::with_capacity(slots.len()));
        for (token, &slot) in slots.iter().enumerate() {
            if slot >= 128 {
                return Err(Error::Encoding);
            }
            let (_, address) = applet
                .virtuals
                .iter()
                .find(|v| v.0 == slot)
                .ok_or(Error::Encoding)?;
            let &(index, sig) = methods.get(address).ok_or(Error::Unsupported)?;
            let Some((&receiver, args)) = sig.arguments.split_first() else {
                return Err(Error::Encoding);
            };
            if sig.invocation != Invocation::Virtual(slot) || receiver != MethodType::This {
                return Err(Error::Unsupported);
            }
            // Short instructions cover boolean, byte and short. Reference
            // instructions omit the declared class. Either leaves the interface
            // declaration incomplete, but its local dispatch slots are known.
            for ty in args.iter().chain(&sig.result) {
                match ty {
                    MethodType::Int => (),
                    MethodType::Short | MethodType::Object => declarations = None,
                    _ => return Err(Error::Unsupported),
                }
            }
            if let Some(exact) = &mut declarations {
                let mut descriptor = alloc::vec![DescriptorType::Primitive(5); args.len()];
                descriptor.push(DescriptorType::Primitive(if sig.result.is_some() {
                    5
                } else {
                    1
                }));
                exact.push(descriptor);
            }
            targets.push(index);
            let arguments: Vec<_> = core::iter::once(MethodType::Interface(id))
                .chain(args.iter().copied())
                .collect();
            table.methods.insert(
                (id, token as u8),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: arguments.into(),
                    result: sig.result,
                },
            );
        }
        table.implementations.insert((None, id), targets);
        if let Some(declarations) = declarations {
            table.descriptors.insert(id, declarations);
        }
    }
    table.exported = exports;
    // Preserve the external constant interfaces already checked by Interfaces::read.
    for (&id, ancestors) in &table.parents {
        parents.entry(id).or_insert_with(|| ancestors.clone());
    }
    table.link_parents(parents)
}
