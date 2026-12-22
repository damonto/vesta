//! Remote metadata of the compact Class component (JCVM 6.9).
use super::{
    bytes, read_signature, word, ClassInfo, DescriptorType, Error, InterfaceTable, Result,
};
use crate::jcvm::rmi::{InterfaceName, RemoteClass};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

// The runtime returns these byte strings in remote references (JCRE 8.3.2).
// A package uses the JVM internal form: unqualified names separated by '/'.
fn unqualified(value: &[u8]) -> bool {
    !value.is_empty()
        && core::str::from_utf8(value).is_ok()
        && !value
            .iter()
            .any(|byte| matches!(byte, 0 | b'.' | b'/' | b';' | b'['))
}

pub(super) fn valid_package_name(value: &[u8]) -> bool {
    value.split(|&byte| byte == b'/').all(unqualified)
}

pub(super) fn read_name(input: &mut &[u8]) -> Result<Vec<u8>> {
    let length = usize::from(bytes(input, 1)?[0]);
    let value = bytes(input, length)?;
    if !unqualified(value) {
        return Err(Error::Encoding);
    }
    Ok(value.to_vec())
}

pub(super) fn read_signatures(input: &mut &[u8]) -> Result<BTreeMap<u16, Vec<DescriptorType>>> {
    let length = word(input)?;
    let mut data = bytes(input, length)?;
    let mut signatures = BTreeMap::new();
    while !data.is_empty() {
        let offset = (length - data.len()) as u16;
        signatures.insert(offset, read_signature(&mut data)?);
    }
    Ok(signatures)
}
pub(super) struct Class {
    name: Vec<u8>,
    modifier: Vec<u8>,
    interfaces: Vec<u16>,
    methods: Vec<(u16, u16, u8)>,
}
impl Class {
    pub(super) fn read(input: &mut &[u8]) -> Result<Self> {
        let count = usize::from(bytes(input, 1)?[0]);
        let mut methods = Vec::with_capacity(count);
        for _ in 0..count {
            let hash = word(input)? as u16;
            if methods
                .last()
                .is_some_and(|&(previous, _, _)| previous >= hash)
            {
                return Err(Error::Encoding);
            }
            methods.push((hash, word(input)? as u16, bytes(input, 1)?[0]));
        }
        let length = usize::from(bytes(input, 1)?[0]);
        let modifier = bytes(input, length)?.to_vec();
        let name = read_name(input)?;
        let count = usize::from(bytes(input, 1)?[0]);
        if count > 15 {
            return Err(Error::Limit);
        }
        let mut interfaces = Vec::with_capacity(count);
        for _ in 0..count {
            let id = word(input)? as u16;
            if interfaces.contains(&id) {
                return Err(Error::Encoding);
            }
            interfaces.push(id);
        }
        Ok(Self {
            name,
            modifier,
            interfaces,
            methods,
        })
    }
}
pub(super) fn link(
    table: &mut InterfaceTable,
    classes: (&ClassInfo, &BTreeMap<u16, ClassInfo>),
    names: &BTreeMap<u16, Vec<u8>>,
    pool: &BTreeMap<u16, Vec<DescriptorType>>,
    parents: &BTreeMap<u16, Vec<u16>>,
    marker: Option<u16>,
    package_name: &[u8],
) -> Result<()> {
    let (applet, helpers) = classes;
    if !names.is_empty() || applet.remote.is_some() || helpers.values().any(|c| c.remote.is_some())
    {
        if package_name.is_empty() {
            return Err(Error::Encoding);
        }
        table.rmi_package_name = package_name.to_vec();
        let package = super::Shared::<[u8]>::from(package_name);
        for (&id, name) in names {
            table.remote_interfaces.insert(
                id,
                InterfaceName {
                    package: package.clone(),
                    name: name.as_slice().into(),
                },
            );
        }
    }
    for info in core::iter::once(applet).chain(helpers.values().filter(|i| !i.extends_applet)) {
        let id = info.offset;
        let receiver = (!info.extends_applet).then_some(id);
        let implements = marker.is_some_and(|m| table.implementations.contains_key(&(receiver, m)));
        if implements != info.remote.is_some() {
            return Err(Error::Encoding);
        }
        let Some(class) = &info.remote else { continue };
        let mut methods = BTreeMap::new();
        let mut allowed = BTreeMap::new();
        let mut covered = BTreeSet::new();
        let mut interfaces = Vec::new();
        for &iface in &class.interfaces {
            let name = table
                .remote_interfaces
                .get(&iface)
                .ok_or(Error::Unsupported)?;
            if interfaces
                .last()
                .is_some_and(|previous: &InterfaceName| previous.package != name.package)
                && interfaces
                    .iter()
                    .any(|previous| previous.package == name.package)
            {
                return Err(Error::Encoding);
            }
            interfaces.push(name.clone());
            covered.insert(iface);
            covered.extend(parents.get(&iface).ok_or(Error::Encoding)?.iter().copied());
        }
        for &iface in table.remote_interfaces.keys() {
            let targets = table.implementations.get(&(receiver, iface));
            if targets.is_some() != covered.contains(&iface) {
                return Err(Error::Encoding);
            }
            if let Some(targets) = targets {
                let descriptors = table.descriptors.get(&iface).ok_or(Error::Encoding)?;
                for (&target, descriptor) in targets.iter().zip(descriptors) {
                    allowed.insert(target, descriptor);
                }
            }
        }
        let mut used = BTreeSet::new();
        for &(hash, offset, token) in &class.methods {
            let descriptor = pool.get(&offset).ok_or(Error::Encoding)?;
            let virtuals = if info.extends_applet {
                &table.applet_virtuals
            } else {
                &table.helper_virtuals
            };
            let target = *virtuals.get(&(id, token)).ok_or(Error::Encoding)?;
            if allowed.get(&target).copied() != Some(descriptor) || !used.insert(target) {
                return Err(Error::Encoding);
            }
            let (result, params) = descriptor.split_last().ok_or(Error::Encoding)?;
            let scalar_or_array =
                |ty: &DescriptorType| matches!(ty, DescriptorType::Primitive(2..=5 | 0xa..=0xd));
            if !params.iter().all(scalar_or_array)
                || !(scalar_or_array(result)
                    || *result == DescriptorType::Primitive(1)
                    || matches!(result,DescriptorType::Reference{array:false,class} if table.remote_interfaces.contains_key(class) || Some(*class)==marker))
            {
                return Err(Error::Unsupported);
            }
            methods.insert(hash, (target, descriptor.clone()));
        }
        if allowed.len() != used.len() {
            return Err(Error::Encoding);
        }
        table.remote_classes.insert(
            id,
            RemoteClass {
                name: class.name.clone(),
                modifier: class.modifier.clone(),
                interfaces,
                methods,
            },
        );
    }
    Ok(())
}
