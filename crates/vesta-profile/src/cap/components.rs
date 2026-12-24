//! Read compact CAP load streams and validate their header, directory and applet entries.
use super::{aid, bytes, double_word, fixed, remote, word, Error, Result};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

#[derive(Clone, Default)]
pub(super) struct Components<'a> {
    pub(super) standard: [Option<&'a [u8]>; 14],
    custom_sizes: BTreeMap<u8, usize>,
}

pub(super) fn parse_components(mut block: &[u8]) -> Result<Components<'_>> {
    let mut components = Components::default();
    while !block.is_empty() {
        let [tag] = fixed(&mut block)?;
        let n = if tag == 13 {
            double_word(&mut block)?
        } else {
            word(&mut block)?
        };
        let payload = bytes(&mut block, n)?;
        log::trace!("CAP component tag={tag} length={n}");
        if tag >= 128 {
            // JCVM §6.2.2: custom data is opaque to this VM. Keep its size
            // until the Directory has been checked, regardless of load order.
            if components.custom_sizes.insert(tag, n).is_some() {
                return Err(Error::Conflict);
            }
            continue;
        }
        let slot = components
            .standard
            .get_mut(usize::from(tag))
            .filter(|_| tag != 0)
            .ok_or(Error::Unsupported)?;
        // A zero Directory size denotes an absent standard component.
        if payload.is_empty() {
            return Err(Error::Encoding);
        }
        if slot.replace(payload).is_some() {
            return Err(Error::Conflict);
        }
    }
    Ok(components)
}

/// Check the CAP Import component against a set of unavailable package AIDs.
pub fn check_import_access(block: &[u8], forbidden: &BTreeSet<&[u8]>) -> Result<()> {
    let mut imports = parse_components(block)?.standard[4].ok_or(Error::Encoding)?;
    let count = bytes(&mut imports, 1)?[0];
    for _ in 0..count {
        bytes(&mut imports, 2)?; // Package minor and major versions.
        if forbidden.contains(aid(&mut imports)?) {
            return Err(Error::Conflict);
        }
    }
    if !imports.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(())
}

pub(super) struct PackageHeader<'a> {
    pub(super) minor: u8,
    pub(super) scalar_int: bool,
    pub(super) package: &'a [u8],
    pub(super) version: [u8; 2],
    pub(super) name: &'a [u8],
    pub(super) static_sizes: [usize; 3],
    pub(super) import_count: u8,
    pub(super) imports: &'a [u8],
}

impl<'a> PackageHeader<'a> {
    pub(super) fn read(parsed: &Components<'a>, applets: &[(&[u8], usize)]) -> Result<Self> {
        let components = &parsed.standard;
        let applet_count = u8::try_from(applets.len()).map_err(|_| Error::Encoding)?;
        let component = |n: usize| components[n].ok_or(Error::Encoding);
        let mut header = component(1)?;
        if bytes(&mut header, 4)? != [0xde, 0xca, 0xff, 0xed] {
            return Err(Error::Encoding);
        }
        let version = bytes(&mut header, 2)?;
        let flags = bytes(&mut header, 1)?[0];
        if !matches!(version, [1..=3, 2]) {
            return Err(Error::RequiredRuntime);
        }
        let scalar_int = flags & 1 != 0;
        if flags & !7 != 0 || (flags & 4 != 0) != (applet_count != 0) {
            return Err(Error::Unsupported);
        }
        if (flags & 2 != 0) != components[10].is_some() {
            return Err(Error::Encoding);
        }
        let package_version = bytes(&mut header, 2)?;
        let package = aid(&mut header)?;
        if applets.iter().any(|(id, _)| *id == package) {
            return Err(Error::Conflict);
        }
        // Compact CAP applet AIDs and their package share the five-byte RID.
        if applets.iter().any(|(id, _)| id[..5] != package[..5]) {
            return Err(Error::Encoding);
        }
        let package_name = if version[0] >= 2 {
            let n = bytes(&mut header, 1)?[0];
            bytes(&mut header, n.into())?
        } else {
            &[]
        };
        // JCVM §6.4 applies the internal-name format to every named package.
        if !header.is_empty()
            || !package_name.is_empty() && !remote::valid_package_name(package_name)
        {
            return Err(Error::Encoding);
        }
        let mut directory = component(2)?;
        if version[0] == 1 && components[12].is_some() {
            return Err(Error::Encoding);
        }
        let count = if version[0] == 1 { 11 } else { 12 };
        for (tag, entry) in components.iter().enumerate().take(count + 1).skip(1) {
            let expected = word(&mut directory)?;
            // The full CAP always contains a Descriptor, even if the loader
            // omits its body. Debug is optional in both the CAP and load stream.
            if tag == 11 && expected == 0 {
                return Err(Error::Encoding);
            }
            if !(entry.is_none() && tag >= 11) && expected != entry.map_or(0, |v| v.len()) {
                return Err(Error::Encoding);
            }
        }
        // Compact 2.3 appends a four-byte Static Resource component size.
        if version[0] == 3 {
            if double_word(&mut directory)? != components[13].map_or(0, <[u8]>::len) {
                return Err(Error::Encoding);
            }
        } else if components[13].is_some() {
            return Err(Error::Unsupported);
        }
        let image_size = word(&mut directory)?;
        let array_count = word(&mut directory)?;
        let array_bytes = word(&mut directory)?;
        let [import_count, directory_applets, custom_count] = fixed(&mut directory)?;
        if directory_applets != applet_count || custom_count > 127 {
            return Err(Error::Encoding);
        }
        let mut declared = BTreeSet::new();
        for _ in 0..custom_count {
            let [tag] = fixed(&mut directory)?;
            let size = word(&mut directory)?;
            aid(&mut directory)?;
            if tag < 128
                || !declared.insert(tag)
                || parsed.custom_sizes.get(&tag).is_some_and(|&n| n != size)
            {
                return Err(Error::Encoding);
            }
        }
        // Off-card components can be omitted from the load stream. Every
        // custom component actually supplied must have a Directory entry.
        if !directory.is_empty()
            || parsed
                .custom_sizes
                .keys()
                .any(|tag| !declared.contains(tag))
        {
            return Err(Error::Encoding);
        }
        let mut imports = component(4)?;
        let n = bytes(&mut imports, 1)?[0];
        if n != import_count || n > 128 {
            return Err(Error::Encoding);
        }
        Ok(Self {
            minor: version[0],
            scalar_int,
            package,
            version: [package_version[1], package_version[0]],
            name: package_name,
            static_sizes: [image_size, array_count, array_bytes],
            import_count: n,
            imports,
        })
    }
}

/// Read the Applet component to resolve an installer before the load is committed.
pub fn load_file_module_aids(block: &[u8]) -> Result<Vec<Vec<u8>>> {
    let components = parse_components(block)?;
    let applets = components.standard[3]
        .map(applet_entries)
        .transpose()?
        .unwrap_or_default();
    PackageHeader::read(&components, &applets)?;
    Ok(applets.into_iter().map(|(aid, _)| aid.to_vec()).collect())
}

pub(super) fn applet_entries(mut table: &[u8]) -> Result<Vec<(&[u8], usize)>> {
    let count = usize::from(bytes(&mut table, 1)?[0]);
    if count == 0 {
        return Err(Error::Encoding);
    }
    let mut modules = Vec::with_capacity(count);
    let mut aids = BTreeSet::new();
    for _ in 0..count {
        let id = aid(&mut table)?;
        if !aids.insert(id) {
            return Err(Error::Conflict);
        }
        modules.push((id, word(&mut table)?));
    }
    if !table.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(modules)
}
